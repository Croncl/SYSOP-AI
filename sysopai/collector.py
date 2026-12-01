"""Coletor assíncrono/não-bloqueante: segue o journald (sshd, sudo, fail2ban, kernel/UFW, AIDE) e grava em SQLite.

`journalctl -f -o json` é um processo filho: o coletor só lê o pipe (nunca bloqueia o
sistema), retoma do cursor após reinício (gravado no banco, na mesma transação dos eventos) e confirma em lote (menos fsync). auditd entra como fonte de CONTEXTO
forense (comandos/arquivos) e NÃO alimenta contagem de brute force, para não duplicar as falhas do sshd.
"""
from __future__ import annotations

import json
import queue
import re
import signal
import sqlite3
import subprocess
import threading
import time

import db as dbm
import alerts
import triage

# useradd/usermod/gpasswd: conta nova e entrada em grupo privilegiado (pós-login, seção 13.16)
WATCH = {"sshd", "sudo", "fail2ban-server", "aide", "kernel", "useradd", "usermod", "gpasswd"}
BATCH_N, BATCH_S = 50, 2.0


def keep(entry: dict) -> str | None:
    """Filtra o que interessa ANTES de gravar (o journal inteiro seria volume inútil). Retorna a mensagem."""
    ident = entry.get("SYSLOG_IDENTIFIER", "")
    msg = entry.get("MESSAGE")
    if not isinstance(msg, str) or ident not in WATCH:
        return None
    if ident == "kernel" and "[UFW " not in msg:
        return None
    return msg


def process(con, line: str, host: str, bert=None) -> bool:
    try:
        e = json.loads(line)
        msg = keep(e)
        if msg is None:
            return False
        ts = int(int(e.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6)
        triage.ingest(con, "journald", host, ts, msg, bert)
        return True
    except (ValueError, TypeError):
        return False  # linha malformada nunca derruba o coletor


CURSOR_SOURCE = "journald"
IDLE_S = 30.0          # sem eventos relevantes, o cursor avança mesmo assim a cada tanto
_CURSOR_RX = re.compile(r"^[a-z]=[0-9a-f]+(;[a-z]=[0-9a-f]+)*$")


def valid_cursor(c) -> bool:
    """Formato do cursor do journald (s=...;i=...;b=...;m=...;t=...;x=...). Valida antes de virar argumento de comando."""
    return isinstance(c, str) and len(c) <= 300 and bool(_CURSOR_RX.match(c))


def get_cursor(con) -> str | None:
    try:
        row = con.execute("SELECT cursor FROM collector_cursor WHERE source=?", (CURSOR_SOURCE,)).fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row and valid_cursor(row[0]) else None


def set_cursor(con, cursor: str) -> None:
    con.execute("INSERT INTO collector_cursor(source,cursor,updated_at) VALUES (?,?,?) "
                "ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor, updated_at=excluded.updated_at",
                (CURSOR_SOURCE, cursor, int(time.time())))


def clear_cursor(con) -> None:
    con.execute("DELETE FROM collector_cursor WHERE source=?", (CURSOR_SOURCE,))


def journal_cmd(cursor: str | None) -> list[str]:
    base = ["journalctl", "-f", "-o", "json", "--no-pager"]
    return base + ([f"--after-cursor={cursor}"] if cursor else ["-n", "0"])


def _line_cursor(line: str) -> str | None:
    try:
        c = json.loads(line).get("__CURSOR")
    except (ValueError, AttributeError):
        return None
    return c if valid_cursor(c) else None


def _flush(con, n: int, last: str | None) -> None:
    """Confirma o lote: eventos e cursor na MESMA transação (nunca um sem o outro)."""
    if n:
        triage.open_incidents(con)
    try:  # alertas (14.4): também no lote vazio, para pegar a ação que o agente deixou pendente
        alerts.scan(con)
    except sqlite3.Error as exc:  # alerta nunca derruba a coleta
        print(f"alertas: {type(exc).__name__}: {exc}", flush=True)
    if last:
        set_cursor(con, last)
    if n or last:
        con.commit()


_FIM = object()


def _reader(stream, q: queue.Queue) -> None:
    """Lê o pipe do journalctl numa thread e entrega as linhas por fila. Exceções (inclusive SystemExit) vão pela
    fila para a thread principal relançá-las; o fim do pipe vira _FIM."""
    try:
        for line in stream:
            q.put(line)
    except BaseException as exc:  # noqa: BLE001 (repassada intacta)
        q.put(exc)
        return
    q.put(_FIM)


def _espera(n: int, last, dt: float) -> float:
    """Quanto esperar por uma linha antes de confirmar o lote sozinho."""
    if n:
        return max(0.05, BATCH_S - dt)
    if last:
        return max(0.05, IDLE_S - dt)
    return 60.0


def run(db_path: str | None = None, host: str = "opad-master", popen=subprocess.Popen):
    """A leitura do pipe fica numa thread; a principal espera na fila com prazo. Assim o lote é confirmado em até
    BATCH_S mesmo que o journal fique quieto. Antes, o laço bloqueava no pipe com a transação de escrita aberta (o
    INSERT do 1º evento abre a transação) até a PRÓXIMA linha chegar, e o agente, ao gravar, esperava os 5 s do
    busy_timeout e falhava com "database is locked" (falha F9 do laboratório de 29/11/2026)."""
    con = dbm.connect(db_path)
    con.execute("CREATE TABLE IF NOT EXISTS collector_cursor "
                "(source TEXT PRIMARY KEY, cursor TEXT NOT NULL, updated_at INTEGER NOT NULL)")
    cursor = get_cursor(con)
    while True:
        p = popen(journal_cmd(cursor), stdout=subprocess.PIPE, text=True, bufsize=1)
        n, t0, last, got = 0, time.time(), None, False
        q: queue.Queue = queue.Queue()
        threading.Thread(target=_reader, args=(p.stdout, q), daemon=True).start()
        try:
            while True:
                try:
                    line = q.get(timeout=_espera(n, last, time.time() - t0))
                except queue.Empty:  # journal quieto: confirma o que já foi lido
                    dt = time.time() - t0
                    if (n and dt >= BATCH_S) or (not n and last and dt >= IDLE_S):
                        _flush(con, n, last)
                        n, t0, last = 0, time.time(), None
                    continue
                if line is _FIM:
                    break
                if isinstance(line, BaseException):
                    raise line
                got = True
                n += process(con, line, host)
                last = _line_cursor(line) or last
                dt = time.time() - t0
                if n >= BATCH_N or (n and dt >= BATCH_S) or (not n and last and dt >= IDLE_S):
                    _flush(con, n, last)
                    n, t0, last = 0, time.time(), None
        finally:  # SIGTERM (SystemExit) ou fim do pipe: não perde o lote em andamento
            _flush(con, n, last)
            if p.poll() is None:
                p.terminate()
        rc = p.wait()
        if cursor and not got and rc > 0:  # o journalctl recusou o cursor (rc<0 é sinal: não é recusa)
            clear_cursor(con)
            con.commit()
            cursor = None
            continue
        return


def _term(*_):
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _term)   # `systemctl stop`: confirma o lote e o cursor antes de sair
    run()
