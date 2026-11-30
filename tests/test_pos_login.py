"""Atividade pós-login (seção 13.16) e alertas locais (seção 14.4)."""
import pytest

import alerts
import collector
import db
import graph as G
import triage

IP = "198.51.100.7"
NOW = 2_000_000
DIA = 86400


@pytest.fixture
def con(tmp_path):
    c = db.init(str(tmp_path / "t.db"))
    yield c
    c.close()


def _ing(con, ts, raw):
    triage.ingest(con, "journald", "h", ts, raw)
    con.commit()


def _fail(con, ip, ts, n):
    for i in range(n):
        _ing(con, ts, f"Failed password for opad from {ip} port {1000 + i} ssh2")


def _ok(con, ip, ts, user="opad"):
    _ing(con, ts, f"Accepted password for {user} from {ip} port 52144 ssh2")


def _sudo(con, ts, cmd, user="opad"):
    _ing(con, ts, f"    {user} : TTY=pts/0 ; PWD=/home/opad ; USER=root ; COMMAND={cmd}")


def _post(con):
    return con.execute("SELECT * FROM incidents WHERE kind='post_login_activity' ORDER BY id").fetchall()


# ----------------------------- regras de conta -----------------------------
@pytest.mark.parametrize("linha,etype,user", [
    ("new user: name=hacker, UID=1002, GID=1002, home=/home/hacker, shell=/bin/bash, from=/dev/pts/1",
     "account_new", "hacker"),
    ("add 'hacker' to group 'sudo'", "account_priv", "hacker"),
    ("add 'hacker' to shadow group 'sudo'", "account_priv", "hacker"),
    ("user hacker added by opad to group docker", "account_priv", "hacker"),
])
def test_regras_de_conta(linha, etype, user):
    c = triage.classify_line(linha)
    assert (c["event_type"], c["user"]) == (etype, user)


def test_grupo_comum_nao_e_privilegiado():
    assert triage.classify_line("add 'maria' to group 'audio'")["event_type"] == "other"


def test_coletor_le_useradd_usermod_gpasswd():
    for ident in ("useradd", "usermod", "gpasswd"):
        assert collector.keep({"SYSLOG_IDENTIFIER": ident, "MESSAGE": "x"}) == "x"


# ----------------------------- login depois de falhas -----------------------------
def test_login_aceito_depois_de_falhas_abre_incidente(con):
    _fail(con, IP, NOW - 300, 12)
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    inc = _post(con)
    assert len(inc) == 1
    assert (inc[0]["severity"], inc[0]["src_ip"]) == ("high", IP)
    assert "depois de 12 falhas" in inc[0]["summary"]


@pytest.mark.parametrize("n,sev", [(3, "medium"), (10, "high"), (50, "critical")])
def test_severidade_pelo_numero_de_falhas(con, n, sev):
    _fail(con, IP, NOW - 300, n)
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    assert _post(con)[0]["severity"] == sev


def test_admin_que_erra_duas_vezes_nao_alarma(con):
    _fail(con, IP, NOW - 120, 2)
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    assert _post(con) == []


def test_falhas_de_outro_ip_ou_antigas_nao_contam(con):
    _fail(con, "203.0.113.9", NOW - 300, 20)       # outro IP
    _fail(con, IP, NOW - 2 * 3600, 20)             # mesmo IP, mas há 2 h
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    assert _post(con) == []


def test_login_so_gera_um_incidente(con):
    _fail(con, IP, NOW - 300, 5)
    _ok(con, IP, NOW - 60)
    for t in (NOW, NOW + 5, NOW + 10):
        triage.open_incidents(con, now=t)
    assert len(_post(con)) == 1


def test_evidencia_do_llm_traz_as_falhas(tmp_path):
    p = str(tmp_path / "g.db")
    con = db.init(p)
    _fail(con, IP, NOW - 300, 6)
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    con.commit()
    iid = _post(con)[0]["id"]
    cap = {}

    def llm(msgs, schema):
        cap["ctx"] = msgs[-1]["content"]
        return '{"action":"notify_only","target":"","confidence":0.9,"reason":"x"}'
    G.build_graph(con, llm, ro_con=db.connect(p, readonly=True)).invoke({"incident_id": iid})
    assert cap["ctx"].count("ssh_fail") == 5 and "ssh_ok" in cap["ctx"]


# ----------------------------- conta e grupo -----------------------------
def test_conta_nova_e_grupo_privilegiado(con):
    _ing(con, NOW - 30, "new user: name=hacker, UID=1002, GID=1002, home=/home/hacker, shell=/bin/bash")
    _ing(con, NOW - 20, "add 'hacker' to group 'sudo'")
    triage.open_incidents(con, now=NOW)
    sev = sorted(r["severity"] for r in _post(con))
    assert sev == ["critical", "high"]


# ----------------------------- sudo inédito -----------------------------
def test_sudo_sem_aprendizado_nao_acusa(con):
    _sudo(con, NOW - 2 * DIA, "/usr/bin/apt update")              # só 2 dias de histórico
    _sudo(con, NOW - 60, "/usr/bin/nc -lvp 4444")
    triage.open_incidents(con, now=NOW)
    assert _post(con) == []


def test_sudo_com_binario_inedito_acusa_e_conhecido_nao(con):
    _sudo(con, NOW - 10 * DIA, "/usr/bin/apt update")
    _sudo(con, NOW - 9 * DIA, "/usr/bin/systemctl restart ssh")
    _sudo(con, NOW - 90, "/usr/bin/apt upgrade")                  # binário conhecido, argumento novo
    _sudo(con, NOW - 60, "/usr/bin/nc -lvp 4444")                 # inédito
    triage.open_incidents(con, now=NOW)
    inc = _post(con)
    assert len(inc) == 1 and "/usr/bin/nc" in inc[0]["summary"] and inc[0]["severity"] == "medium"


def test_sudo_inedito_e_por_usuario(con):
    _sudo(con, NOW - 10 * DIA, "/usr/bin/apt update", user="opad")
    _sudo(con, NOW - 60, "/usr/bin/apt update", user="sysop")
    triage.open_incidents(con, now=NOW)
    assert len(_post(con)) == 1


# ----------------------------- regra por tipo -----------------------------
def test_pos_login_nunca_bane(con):
    d = G.Decision(action="block_ip", target=IP, confidence=0.99, reason="x")
    why = G.validate_decision(d, con=con, evidence_ids=set(), evidence_ips={IP}, n_events=50,
                              kind="post_login_activity")
    assert "não permitida" in why


# ----------------------------- alertas -----------------------------
def _sink():
    out = []
    return out, lambda level, text: out.append((level, text))


def test_alerta_sai_uma_vez_e_de_novo_quando_a_severidade_sobe(con):
    out, sink = _sink()
    for p in range(20, 32):
        _ing(con, NOW - 60, f"[UFW BLOCK] IN=wlan0 OUT= MAC=aa SRC={IP} DST=192.168.0.4 PROTO=TCP SPT=1 DPT={p}")
    triage.open_incidents(con, now=NOW)
    assert alerts.scan(con, sink, now=NOW) == 0               # port_scan medium: sem alerta
    _ing(con, NOW - 50, f"Connection closed by {IP} port 41858")
    triage.open_incidents(con, now=NOW + 1)                   # agravante: medium -> high
    assert alerts.scan(con, sink, now=NOW) == 1
    assert alerts.scan(con, sink, now=NOW) == 0               # idempotente
    assert out[0][0] == "high" and "port_scan" in out[0][1]


def test_pos_login_alerta_em_qualquer_severidade(con):
    out, sink = _sink()
    _fail(con, IP, NOW - 300, 3)
    _ok(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    assert alerts.scan(con, sink, now=NOW) == 1 and out[0][0] == "medium"


def test_acao_pendente_alerta(con):
    out, sink = _sink()
    con.execute("INSERT INTO incidents(opened_at,kind,severity,src_ip,n_events,status) "
                "VALUES (1,'ssh_bruteforce','medium',?,12,'pending_approval')", (IP,))
    con.execute("INSERT INTO agent_actions(ts,incident_id,tool,args_json,status) VALUES (1,1,'ban_ip_fail2ban',?, 'pending')",
                (f'{{"ip": "{IP}"}}',))
    assert alerts.scan(con, sink, now=NOW) == 1
    assert "aguarda aprovação" in out[0][1] and "show-action 1" in out[0][1]


def test_texto_do_alerta_sem_escape_ansi(con):
    out, sink = _sink()
    _ing(con, NOW - 30, "new user: name=\x1b[2J\x1b[31mevil, UID=1002")
    triage.open_incidents(con, now=NOW)
    alerts.scan(con, sink, now=NOW)
    assert out and all("\x1b" not in t for _, t in out)


def test_journal_indisponivel_nao_derruba(con):
    def quebra(level, text):
        raise OSError("sem /dev/log")
    _ing(con, NOW - 30, "add 'x' to group 'sudo'")
    triage.open_incidents(con, now=NOW)
    assert alerts.scan(con, quebra, now=NOW) == 1             # registrado no banco mesmo assim
    assert len(alerts.recent(con, 0)) == 1


def test_recent_em_banco_antigo_sem_tabela(tmp_path):
    p = str(tmp_path / "velho.db")
    db.init(p).execute("DROP TABLE IF EXISTS alerts").connection.commit()
    assert alerts.recent(db.connect(p, readonly=True), 0) == []
