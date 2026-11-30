"""Alertas locais: avisam o administrador do que precisa de olho humano. Nada sai da máquina (seção 14.4).

Canal: journal, com SYSLOG_IDENTIFIER `sysopai-alert` (facility auth). Funciona de dentro do sandbox do coletor
(RestrictAddressFamilies=AF_UNIX e NoNewPrivileges, que impedem `wall`) e o admin lê sem sudo se estiver no grupo
systemd-journal:  journalctl -t sysopai-alert -f   (ou o aviso no login, deploy/profile.d/sysopai-alerts.sh).

Quem decide o que vira alerta é o CÓDIGO, a partir do banco (nunca o LLM):
- incidente ativo com severidade high/critical (de novo a cada subida de severidade);
- incidente de tipo que sempre pede olho humano (pós-login, integridade), em qualquer severidade;
- ação de escrita aguardando aprovação.
Cada alerta sai uma vez: a tabela `alerts` guarda a chave (objeto, id, motivo).

O texto vem do banco, e parte dele (usuário, comando) veio do atacante: passa por `sanitize`, que tira controle e
ANSI. Um alerta lido num terminal não pode virar injeção de sequência de escape.
"""
from __future__ import annotations

import sqlite3
import syslog
import time
from typing import Callable

from triage import sanitize

IDENT = "sysopai-alert"
ALWAYS_KINDS = ("post_login_activity", "integrity_change")
ALERT_SEVERITIES = ("high", "critical")
ACTIVE = ("open", "analyzed", "pending_approval")
_PRIO = {"critical": syslog.LOG_CRIT, "high": syslog.LOG_ERR, "medium": syslog.LOG_WARNING, "low": syslog.LOG_NOTICE}

DDL = """CREATE TABLE IF NOT EXISTS alerts (
    id     INTEGER PRIMARY KEY,
    ts     INTEGER NOT NULL,
    obj    TEXT    NOT NULL,          -- incident | action
    obj_id INTEGER NOT NULL,
    reason TEXT    NOT NULL,          -- ex.: sev=high, pending
    level  TEXT    NOT NULL,
    text   TEXT    NOT NULL,
    UNIQUE (obj, obj_id, reason)
)"""


def _journal(level: str, text: str) -> None:
    syslog.openlog(IDENT, 0, syslog.LOG_AUTH)
    syslog.syslog(_PRIO.get(level, syslog.LOG_WARNING), text)


def emit(con: sqlite3.Connection, obj: str, obj_id: int, reason: str, level: str, text: str,
         sink: Callable[[str, str], None] = _journal, now: int | None = None) -> bool:
    """Grava e envia o alerta se ainda não saiu. Retorna True se saiu agora. Falha do envio não derruba o chamador."""
    text = sanitize(text, 300)
    cur = con.execute("INSERT OR IGNORE INTO alerts(ts,obj,obj_id,reason,level,text) VALUES (?,?,?,?,?,?)",
                      (now or int(time.time()), obj, obj_id, reason, level, text))
    if not cur.rowcount:
        return False
    try:
        sink(level, f"[{level}] {text}")
    except OSError:
        pass  # o registro no banco fica; o journal indisponível não para a coleta
    return True


def scan(con: sqlite3.Connection, sink: Callable[[str, str], None] = _journal, now: int | None = None) -> int:
    """Varre incidentes ativos e ações pendentes e emite o que ainda não saiu. Idempotente. Retorna quantos saíram."""
    con.execute(DDL)
    n = 0
    q = (f"SELECT id, kind, severity, src_ip, summary FROM incidents WHERE status IN ({','.join('?' * len(ACTIVE))}) "
         f"AND (severity IN ({','.join('?' * len(ALERT_SEVERITIES))}) OR kind IN ({','.join('?' * len(ALWAYS_KINDS))}))")
    for r in con.execute(q, (*ACTIVE, *ALERT_SEVERITIES, *ALWAYS_KINDS)).fetchall():
        txt = f"incidente #{r['id']} {r['kind']} sev={r['severity']} ip={r['src_ip'] or '-'}: {r['summary'] or ''}"
        n += emit(con, "incident", r["id"], f"sev={r['severity']}", r["severity"], txt, sink, now)
    for r in con.execute("SELECT id, incident_id, tool, args_json FROM agent_actions WHERE status = 'pending'").fetchall():
        txt = (f"ação #{r['id']} ({r['tool']} {r['args_json']}) do incidente #{r['incident_id']} aguarda aprovação: "
               f"sysopai show-action {r['id']}")
        n += emit(con, "action", r["id"], "pending", "high", txt, sink, now)
    return n


def recent(con: sqlite3.Connection, since: int) -> list[sqlite3.Row]:
    """Leitura (aceita conexão só leitura): sem a tabela ainda, não há alerta."""
    if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts'").fetchone() is None:
        return []
    return con.execute("SELECT * FROM alerts WHERE ts >= ? ORDER BY id", (since,)).fetchall()
