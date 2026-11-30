"""Camada 1: triagem barata. Regras primeiro (µs); BERT só para linhas que as regras não resolvem.

Medida de projeto: classificar TODA linha com BERT em 6xA55 custa dezenas de ms/linha (~50-150 ms
[Estimativa], medir) e disputa a mesma banda de memória do LLM. Por isso: regras -> (opcional) BERT
-> LLM só em lote. Agregação de incidentes é SQL, não modelo.
"""
from __future__ import annotations

import re
import sqlite3
import time
from typing import Callable, Optional

import db

IPV4 = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
RULES: list[tuple[re.Pattern, str, str, str]] = [
    # (regex, event_type, label, unit)
    (re.compile(rf"Failed password for (?:invalid user )?(?P<user>\S+) from {IPV4}"), "ssh_fail", "bruteforce", "sshd"),
    (re.compile(rf"Invalid user (?P<user>\S*) from {IPV4}"), "ssh_invalid_user", "bruteforce", "sshd"),
    (re.compile(rf"Accepted \S+ for (?P<user>\S+) from {IPV4}"), "ssh_ok", "normal", "sshd"),
    # Sondagem de serviço (reconhecimento; ATT&CK T1595.002, T1046): conexão que fecha ANTES de autenticar e sem
    # usuário. É o rastro de `nmap -sV`, `ssh-keyscan`, `ssh-audit` e banner grabbing, mas também de health check e de
    # cliente que desistiu: por isso é AGRAVANTE de outro incidente, e incidente próprio só quando repetida (13.15).
    # Com usuário ("by authenticating user X ...") não casa: aquilo é tentativa de login, não sondagem.
    (re.compile(rf"Connection (?:closed|reset) by {IPV4} port \d+(?: \[preauth\])?\s*$"), "ssh_probe", "minor", "sshd"),
    (re.compile(rf"banner exchange: Connection from {IPV4} port \d+: invalid format"), "ssh_probe", "minor", "sshd"),
    (re.compile(rf"Did not receive identification string from {IPV4}"), "ssh_probe", "minor", "sshd"),
    (re.compile(r"\[UFW BLOCK\].*SRC=(?P<ip>[0-9A-Fa-f.:]+)"), "ufw_block", "minor", "ufw"),
    (re.compile(r"^\s*(?P<user>\S+) : .*\bCOMMAND="), "sudo", "minor", "sudo"),
    # contas (seção 13.16): useradd, usermod -aG, gpasswd -a. Grupo privilegiado = dá root ou o equivalente.
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "account_new", "minor", "useradd"),
    (re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?:sudo|adm|docker|disk|root|wheel|lxd|systemd-journal)'"),
     "account_priv", "minor", "usermod"),
    (re.compile(r"user (?P<user>\S+) added by \S+ to group (?:sudo|adm|docker|disk|root|wheel|lxd|systemd-journal)\b"),
     "account_priv", "minor", "gpasswd"),
    (re.compile(rf"\] Ban {IPV4}"), "f2b_ban", "minor", "fail2ban"),
    (re.compile(r"AIDE found differences|changed files:"), "aide_change", "critical", "aide"),
]
# porta de destino em linhas [UFW BLOCK]; \b evita casar SPT=
DPT = re.compile(r"\bDPT=(\d{1,5})\b")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]|\x1b\[[0-9;]*[A-Za-z]")


def sanitize(s: str, limit: int = 160) -> str:
    """Log é entrada do ATACANTE (usuário SSH, user-agent...). Sem controle/ANSI, sem '<' '>' (não fecham
    a tag <evidence>), colapsa espaços, trunca. Não é garantia contra injeção: é redução de superfície."""
    s = _CTRL.sub(" ", s).replace("<", "‹").replace(">", "›")
    return re.sub(r"\s+", " ", s).strip()[:limit]


def classify_line(raw: str, bert: Optional[Callable[[str], tuple[str, float]]] = None) -> dict:
    for rx, etype, label, unit in RULES:
        m = rx.search(raw)
        if m:
            gd = m.groupdict()
            return {"event_type": etype, "label": label, "score": 1.0, "labeler": "rule",
                    "src_ip": gd.get("ip"), "user": (gd.get("user") or None), "unit": unit}
    if bert:  # só o que as regras não cobrem
        label, score = bert(raw)
        return {"event_type": "other", "label": label, "score": score, "labeler": "bert",
                "src_ip": None, "user": None, "unit": ""}
    return {"event_type": "other", "label": "normal", "score": 0.5, "labeler": "rule",
            "src_ip": None, "user": None, "unit": ""}


def ingest(con: sqlite3.Connection, source: str, host: str, ts: int, raw: str, bert=None) -> int:
    c = classify_line(raw, bert)
    cur = con.execute(
        "INSERT INTO raw_events(ts,source,host,unit,event_type,src_ip,user,raw,label,label_score,labeler)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ts, source, host, c["unit"], c["event_type"], c["src_ip"], c["user"], raw[:2000],
         c["label"], c["score"], c["labeler"]))
    return cur.lastrowid


def _ssh_severity(n: int) -> str:
    return "critical" if n >= 200 else "high" if n >= 50 else "medium"


ACTIVE = ("open", "analyzed", "pending_approval")  # incidente "em andamento": recebe eventos novos do mesmo IP


def open_incidents(con: sqlite3.Connection, now: int | None = None, window_s: int = 600,
                   threshold: int = 10, port_threshold: int = 10) -> list[int]:
    """Um incidente por (kind, IP) por janela. Severidade por contagem — decisão do CÓDIGO.
    Força bruta SSH é UM incidente enquanto durar: se o IP já tem um ssh_bruteforce ativo cujo último evento está na
    janela, as falhas novas são ANEXADAS a ele (contagem e severidade recalculadas), em vez de abrir outro a cada
    `threshold` falhas (cada incidente novo custaria uma chamada de LLM). Mesma regra do port scan. Retorna só os ids
    dos incidentes NOVOS."""
    now = now or int(time.time())
    ids = []
    rows = con.execute(
        "SELECT src_ip, count(*) n, min(ts) f, max(ts) l FROM raw_events "
        "WHERE ts >= ? AND label IN ('bruteforce','critical') AND src_ip IS NOT NULL AND incident_id IS NULL "
        "GROUP BY src_ip", (now - window_s,)).fetchall()
    for r in rows:
        existing = con.execute(
            "SELECT id FROM incidents WHERE kind = 'ssh_bruteforce' AND src_ip = ? "
            f"AND status IN ({','.join('?' * len(ACTIVE))}) AND last_ts >= ? ORDER BY id DESC LIMIT 1",
            (r["src_ip"], *ACTIVE, now - window_s)).fetchone()
        if existing is not None:  # mesmo ataque em andamento: anexa e recalcula
            iid = existing["id"]
            con.execute("UPDATE raw_events SET incident_id=? WHERE src_ip=? AND ts>=? AND incident_id IS NULL "
                        "AND label IN ('bruteforce','critical')", (iid, r["src_ip"], now - window_s))
            t = con.execute("SELECT count(*) n, min(ts) f, max(ts) l FROM raw_events WHERE incident_id=?",
                            (iid,)).fetchone()
            sev = _ssh_severity(t["n"])
            con.execute("UPDATE incidents SET n_events=?, first_ts=?, last_ts=?, severity=?, summary=? WHERE id=?",
                        (t["n"], t["f"], t["l"], sev,
                         f"{t['n']} falhas de autenticação de {r['src_ip']} (ataque em andamento)", iid))
            db.audit(con, "collector", "incident_updated",
                     {"id": iid, "kind": "ssh_bruteforce", "severity": sev, "ip": r["src_ip"], "n": t["n"]})
            continue
        if r["n"] < threshold:
            continue
        sev = _ssh_severity(r["n"])
        cur = con.execute(
            "INSERT OR IGNORE INTO incidents(opened_at,kind,severity,src_ip,n_events,first_ts,last_ts,summary)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (now, "ssh_bruteforce", sev, r["src_ip"], r["n"], r["f"], r["l"],
             f"{r['n']} falhas de autenticação de {r['src_ip']} em {window_s // 60} min"))
        if cur.rowcount:
            iid = cur.lastrowid
            db.audit(con, "collector", "incident_opened",
                     {"id": iid, "kind": "ssh_bruteforce", "severity": sev, "ip": r["src_ip"], "n": r["n"]})
            con.execute("UPDATE raw_events SET incident_id=? WHERE src_ip=? AND ts>=? AND incident_id IS NULL "
                        "AND label IN ('bruteforce','critical')", (iid, r["src_ip"], now - window_s))
            ids.append(iid)
    ids += open_port_scan_incidents(con, now, window_s, port_threshold)
    ids += open_probe_incidents(con, now, window_s)
    apply_recon(con, now, window_s)
    ids += open_post_login_incidents(con, now, window_s)
    return ids


def _port_stats(con: sqlite3.Connection, incident_id: int) -> tuple[int, int, int, int]:
    """(portas distintas, eventos, primeiro ts, último ts) de TODOS os eventos já ligados ao incidente."""
    ports: set[int] = set()
    n, f, l = 0, None, None
    for r in con.execute("SELECT ts, raw FROM raw_events WHERE incident_id = ?", (incident_id,)):
        m = DPT.search(r["raw"])
        if m and int(m.group(1)) <= 65535:
            ports.add(int(m.group(1)))
            n += 1
            f = r["ts"] if f is None else min(f, r["ts"])
            l = r["ts"] if l is None else max(l, r["ts"])
    return len(ports), n, f or 0, l or 0


def _scan_severity(n_ports: int) -> str:
    return "critical" if n_ports >= 1000 else "high" if n_ports >= 100 else "medium"


def open_port_scan_incidents(con: sqlite3.Connection, now: int | None = None, window_s: int = 600,
                             port_threshold: int = 10) -> list[int]:
    """port_scan: um IP que bate em >= port_threshold portas DISTINTAS bloqueadas pelo UFW na janela.
    Conta portas distintas, não eventos: 500 bloqueios na mesma porta é insistência, não varredura.
    Uma varredura é UM incidente: se o IP já tem um port_scan ativo (open/analyzed/pending_approval) cujo
    último evento está na janela, os eventos novos são ANEXADOS a ele (e contagem/severidade recalculadas),
    em vez de abrir outro a cada 10 portas. Retorna só os ids dos incidentes NOVOS.
    Severidade e contagens vêm do SQL/código, nunca do modelo."""
    now = now or int(time.time())
    ids: list[int] = []
    cands = con.execute(
        "SELECT src_ip, count(*) n FROM raw_events "
        "WHERE ts >= ? AND event_type = 'ufw_block' AND src_ip IS NOT NULL AND incident_id IS NULL "
        "GROUP BY src_ip", (now - window_s,)).fetchall()
    for c in cands:
        ip = c["src_ip"]
        existing = con.execute(
            "SELECT id FROM incidents WHERE kind = 'port_scan' AND src_ip = ? "
            "AND status IN ('open','analyzed','pending_approval') AND last_ts >= ? ORDER BY id DESC LIMIT 1",
            (ip, now - window_s)).fetchone()
        if existing is None and c["n"] < port_threshold:
            continue  # poucos eventos e nenhum incidente aberto: o parse do raw nem é feito
        ev: list[tuple[int, int]] = []
        ports: set[int] = set()
        for r in con.execute(
                "SELECT id, ts, raw FROM raw_events WHERE src_ip = ? AND ts >= ? "
                "AND event_type = 'ufw_block' AND incident_id IS NULL", (ip, now - window_s)):
            m = DPT.search(r["raw"])
            if m and int(m.group(1)) <= 65535:
                ports.add(int(m.group(1)))
                ev.append((r["id"], r["ts"]))
        if not ev:
            continue
        if existing is not None:  # mesma varredura em andamento: anexa e recalcula
            iid = existing["id"]
            con.executemany("UPDATE raw_events SET incident_id = ? WHERE id = ?", [(iid, i) for i, _ in ev])
            np_, n, first, last = _port_stats(con, iid)
            sev = _scan_severity(np_)
            con.execute("UPDATE incidents SET n_events = ?, first_ts = ?, last_ts = ?, severity = ?, summary = ? "
                        "WHERE id = ?",
                        (n, first, last, sev,
                         f"{n} bloqueios UFW de {ip} em {np_} portas distintas", iid))
            db.audit(con, "collector", "incident_updated",
                     {"id": iid, "kind": "port_scan", "severity": sev, "ip": ip, "n": n, "ports": np_})
            continue
        if len(ports) < port_threshold:
            continue
        np_, n = len(ports), len(ev)
        sev = _scan_severity(np_)
        cur = con.execute(
            "INSERT OR IGNORE INTO incidents(opened_at,kind,severity,src_ip,n_events,first_ts,last_ts,summary)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (now, "port_scan", sev, ip, n, min(t for _, t in ev), max(t for _, t in ev),
             f"{n} bloqueios UFW de {ip} em {np_} portas distintas em {window_s // 60} min"))
        if cur.rowcount:
            iid = cur.lastrowid
            db.audit(con, "collector", "incident_opened",
                     {"id": iid, "kind": "port_scan", "severity": sev, "ip": ip, "n": n, "ports": np_})
            con.executemany("UPDATE raw_events SET incident_id = ? WHERE id = ?", [(iid, i) for i, _ in ev])
            ids.append(iid)
    return ids


# ------------------------- sondagem de serviço (reconhecimento) -------------------------
# Decisões da seção 13.15 do IMPLANTACAO.md:
# - Uma sondagem isolada deixa UMA linha no sshd (medido na placa em 29/11/2026 com `nmap -sV -p 22`), igual à de um
#   health check: sozinha não é prova. Vale como AGRAVANTE de port_scan/ssh_bruteforce do mesmo IP e, repetida
#   (>= PROBE_THRESHOLD na janela), como incidente próprio `service_probe`.
# - Janela de 60 min (RECON_LOOKBACK_S): o reconhecimento costuma vir antes do ataque; janela longa demais arrisca
#   agravar o incidente de quem recebeu o IP depois (DHCP, CGNAT). É parâmetro de projeto, não norma.
# - O agravante sobe a severidade em UM nível e entra no resumo. É calculado aqui (SQL), nunca pelo modelo, e não
#   mexe em n_events nem na confiança: o bloqueio continua exigindo os 10 eventos de MIN_EVENTS_TO_BLOCK.
RECON_LOOKBACK_S = 3600
PROBE_THRESHOLD = 5
RECON_KINDS = ("ssh_bruteforce", "port_scan")
AGRAVANTE_SEP = " | agravante: "
_NEXT_SEV = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}


def recon_window(inc, window_s: int = 600, lookback_s: int = RECON_LOOKBACK_S) -> tuple[int, int]:
    """Intervalo [início, fim] em que uma sondagem do mesmo IP agrava o incidente.
    ssh_bruteforce: só ANTES do ataque, porque o próprio hydra fecha conexões em preauth e se agravaria sozinho.
    port_scan: de antes até o fim da varredura (+ janela), porque o SYN scan não deixa linha no sshd; o fim limitado
    evita que a sondagem de um novo dono do IP, horas depois, agrave um incidente antigo ainda ativo."""
    first = inc["first_ts"] or 0
    if inc["kind"] == "ssh_bruteforce":
        return first - lookback_s, first - 1
    return first - lookback_s, (inc["last_ts"] or first) + window_s


def probes_in(con: sqlite3.Connection, ip: str, since: int, until: int) -> int:
    return con.execute("SELECT count(*) FROM raw_events WHERE event_type = 'ssh_probe' AND src_ip = ? "
                       "AND ts BETWEEN ? AND ?", (ip, since, until)).fetchone()[0]


def _base_severity(con: sqlite3.Connection, inc) -> str:
    if inc["kind"] == "port_scan":
        return _scan_severity(_port_stats(con, inc["id"])[0])
    return _ssh_severity(inc["n_events"])


def apply_recon(con: sqlite3.Connection, now: int | None = None, window_s: int = 600,
                lookback_s: int = RECON_LOOKBACK_S) -> list[int]:
    """Agravante: incidente ativo de port_scan/ssh_bruteforce cujo IP sondou serviços abertos na janela de
    `recon_window` sobe um nível de severidade e ganha a contagem no resumo. Idempotente: recalcula a partir da
    severidade-base a cada chamada (as atualizações dos detectores reescrevem severidade e resumo). Retorna os ids
    alterados."""
    now = now or int(time.time())
    changed: list[int] = []
    rows = con.execute(
        f"SELECT * FROM incidents WHERE kind IN ({','.join('?' * len(RECON_KINDS))}) "
        f"AND status IN ({','.join('?' * len(ACTIVE))}) AND last_ts >= ?",
        (*RECON_KINDS, *ACTIVE, now - lookback_s - window_s)).fetchall()
    for inc in rows:
        since, until = recon_window(inc, window_s, lookback_s)
        n = probes_in(con, inc["src_ip"], since, until)
        if not n:
            continue
        sev = _NEXT_SEV[_base_severity(con, inc)]
        base = (inc["summary"] or "").split(AGRAVANTE_SEP)[0]
        quando = "antes do ataque" if inc["kind"] == "ssh_bruteforce" else "antes ou durante a varredura"
        summary = f"{base}{AGRAVANTE_SEP}sondou serviços abertos {n} vez(es) {quando} (até {lookback_s // 60} min)"
        if sev == inc["severity"] and summary == inc["summary"]:
            continue
        con.execute("UPDATE incidents SET severity = ?, summary = ? WHERE id = ?", (sev, summary, inc["id"]))
        db.audit(con, "collector", "incident_aggravated",
                 {"id": inc["id"], "kind": inc["kind"], "ip": inc["src_ip"], "probes": n, "severity": sev})
        changed.append(inc["id"])
    return changed


def _probe_severity(n: int) -> str:
    return "high" if n >= 50 else "medium"


def open_probe_incidents(con: sqlite3.Connection, now: int | None = None, window_s: int = 600,
                         threshold: int = PROBE_THRESHOLD) -> list[int]:
    """service_probe: um IP que sonda serviços abertos >= threshold vezes na janela, SEM port_scan/ssh_bruteforce
    ativo (se houver, a sondagem é agravante dele, via apply_recon). Um incidente por sondagem em andamento, como os
    outros detectores. Retorna só os ids NOVOS."""
    now = now or int(time.time())
    ids: list[int] = []
    cands = con.execute(
        "SELECT src_ip, count(*) n FROM raw_events WHERE ts >= ? AND event_type = 'ssh_probe' "
        "AND src_ip IS NOT NULL AND incident_id IS NULL GROUP BY src_ip", (now - window_s,)).fetchall()
    for c in cands:
        ip = c["src_ip"]
        outro = con.execute(
            f"SELECT 1 FROM incidents WHERE kind IN ({','.join('?' * len(RECON_KINDS))}) AND src_ip = ? "
            f"AND status IN ({','.join('?' * len(ACTIVE))}) AND last_ts >= ? LIMIT 1",
            (*RECON_KINDS, ip, *ACTIVE, now - window_s)).fetchone()
        if outro is not None:
            continue
        existing = con.execute(
            "SELECT id FROM incidents WHERE kind = 'service_probe' AND src_ip = ? "
            f"AND status IN ({','.join('?' * len(ACTIVE))}) AND last_ts >= ? ORDER BY id DESC LIMIT 1",
            (ip, *ACTIVE, now - window_s)).fetchone()
        if existing is None and c["n"] < threshold:
            continue
        if existing is not None:
            iid = existing["id"]
        else:
            cur = con.execute(
                "INSERT OR IGNORE INTO incidents(opened_at,kind,severity,src_ip,n_events,first_ts,last_ts,summary)"
                " VALUES (?,?,?,?,0,?,?,'')", (now, "service_probe", _probe_severity(c["n"]), ip, now, now))
            if not cur.rowcount:
                continue
            iid = cur.lastrowid
            ids.append(iid)
        con.execute("UPDATE raw_events SET incident_id = ? WHERE src_ip = ? AND ts >= ? AND incident_id IS NULL "
                    "AND event_type = 'ssh_probe'", (iid, ip, now - window_s))
        t = con.execute("SELECT count(*) n, min(ts) f, max(ts) l FROM raw_events WHERE incident_id = ?",
                        (iid,)).fetchone()
        sev = _probe_severity(t["n"])
        con.execute("UPDATE incidents SET n_events = ?, first_ts = ?, last_ts = ?, severity = ?, summary = ? "
                    "WHERE id = ?",
                    (t["n"], t["f"], t["l"], sev,
                     f"{t['n']} sondagens de serviço aberto (SSH) de {ip} sem autenticar", iid))
        db.audit(con, "collector", "incident_opened" if existing is None else "incident_updated",
                 {"id": iid, "kind": "service_probe", "severity": sev, "ip": ip, "n": t["n"]})
    return ids


# ------------------------------ atividade pós-login (13.16) ------------------------------
# A equipe compartilha a conta opad e entra de vários PCs com IP do DHCP: "login de IP novo" sozinho seria alarme o
# tempo todo. Os sinais usados são os que continuam raros nesse cenário:
#   1. login aceito de um IP que acabou de errar a senha (força bruta que deu certo);
#   2. conta nova ou entrada em grupo privilegiado;
#   3. comando sudo (binário) nunca usado por aquele usuário, depois de um período de aprendizado.
# Todos viram `post_login_activity`, em que a regra por tipo só permite notificar e investigar (banir ali pode
# derrubar o próprio administrador). Cada evento é ligado a um incidente só uma vez.
POST_LOGIN_KIND = "post_login_activity"
FAILS_BEFORE_OK = 3              # falhas do mesmo IP antes do login aceito
SUDO_LEARN_S = 7 * 86400         # sem 7 dias de histórico de sudo, não há linha de base: não acusa nada
_SUDO_BIN = re.compile(r"\bCOMMAND=(\S+)")


def _open_post_login(con, now: int, sev: str, ip: str | None, n: int, ts: int, summary: str, event_ids: list[int],
                     tag: str) -> int | None:
    cur = con.execute(
        "INSERT INTO incidents(opened_at,kind,severity,src_ip,n_events,first_ts,last_ts,summary) VALUES (?,?,?,?,?,?,?,?)",
        (now, POST_LOGIN_KIND, sev, ip, n, ts, ts, summary))
    iid = cur.lastrowid
    con.executemany("UPDATE raw_events SET incident_id = ? WHERE id = ?", [(iid, e) for e in event_ids])
    db.audit(con, "collector", "incident_opened",
             {"id": iid, "kind": POST_LOGIN_KIND, "signal": tag, "severity": sev, "ip": ip, "n": n})
    return iid


def open_post_login_incidents(con: sqlite3.Connection, now: int | None = None, window_s: int = 600,
                              fails_threshold: int = FAILS_BEFORE_OK, lookback_s: int = RECON_LOOKBACK_S,
                              learn_s: int = SUDO_LEARN_S) -> list[int]:
    now = now or int(time.time())
    ids: list[int] = []
    # 1. login aceito depois de falhas do mesmo IP
    for ok in con.execute("SELECT id, ts, src_ip, user FROM raw_events WHERE event_type = 'ssh_ok' "
                          "AND incident_id IS NULL AND src_ip IS NOT NULL AND ts >= ?", (now - window_s,)).fetchall():
        n = con.execute("SELECT count(*) FROM raw_events WHERE src_ip = ? AND label = 'bruteforce' AND ts BETWEEN ? AND ?",
                        (ok["src_ip"], ok["ts"] - lookback_s, ok["ts"])).fetchone()[0]
        if n < fails_threshold:
            continue
        sev = "critical" if n >= 50 else "high" if n >= 10 else "medium"
        ids.append(_open_post_login(
            con, now, sev, ok["src_ip"], n + 1, ok["ts"],
            f"login aceito de {ok['src_ip']} (usuário {sanitize(ok['user'] or '-', 32)}) depois de {n} falhas "
            f"do mesmo IP em até {lookback_s // 60} min", [ok["id"]], "success_after_fails"))
    # 2. conta nova / grupo privilegiado
    for e in con.execute("SELECT id, ts, event_type, user FROM raw_events WHERE event_type IN ('account_new','account_priv') "
                         "AND incident_id IS NULL AND ts >= ?", (now - window_s,)).fetchall():
        priv = e["event_type"] == "account_priv"
        what = "entrou em grupo privilegiado" if priv else "conta nova criada"
        ids.append(_open_post_login(con, now, "critical" if priv else "high", None, 1, e["ts"],
                                    f"{what}: {sanitize(e['user'] or '-', 32)}", [e["id"]], e["event_type"]))
    # 3. sudo com binário inédito para o usuário (só depois do aprendizado)
    first = con.execute("SELECT min(ts) FROM raw_events WHERE event_type = 'sudo'").fetchone()[0]
    if first is not None and first <= now - learn_s:
        for e in con.execute("SELECT id, ts, user, raw FROM raw_events WHERE event_type = 'sudo' "
                             "AND incident_id IS NULL AND ts >= ?", (now - window_s,)).fetchall():
            m = _SUDO_BIN.search(e["raw"])
            if not m:
                continue
            binario = m.group(1)
            visto = con.execute("SELECT 1 FROM raw_events WHERE event_type = 'sudo' AND user IS ? AND ts < ? "
                                "AND instr(raw, ?) > 0 LIMIT 1", (e["user"], e["ts"], f"COMMAND={binario}")).fetchone()
            if visto:
                continue
            ids.append(_open_post_login(con, now, "medium", None, 1, e["ts"],
                                        f"sudo com comando inédito para {sanitize(e['user'] or '-', 32)}: "
                                        f"{sanitize(binario, 80)}", [e["id"]], "sudo_new_binary"))
    return ids
