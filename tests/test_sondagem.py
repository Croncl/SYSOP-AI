"""Sondagem de serviço (seção 13.15): regra, agravante por janela de tempo e incidente service_probe."""
import pytest

import db
import graph as G
import triage

IP = "198.51.100.7"
NOW = 100_000
H = 3600

# Linhas reais do journal da placa, `nmap -sV -p 22,9090` do PC em 29/11/2026 20:23 (IP trocado pelo de documentação).
REAL_KEX = "error: kex_exchange_identification: Connection closed by remote host"
REAL_CLOSE = f"Connection closed by {IP} port 41858"


@pytest.fixture
def con(tmp_path):
    c = db.init(str(tmp_path / "t.db"))
    yield c
    c.close()


def _probe(con, ip, ts, n=1):
    for i in range(n):
        triage.ingest(con, "journald", "h", ts, f"Connection closed by {ip} port {40000 + i} [preauth]")
    con.commit()


def _scan(con, ip, ts, ports=range(20, 32)):
    for p in ports:
        triage.ingest(con, "journald", "h", ts, f"[UFW BLOCK] IN=wlan0 OUT= MAC=aa SRC={ip} DST=192.168.0.4 "
                                                f"LEN=44 PROTO=TCP SPT=40000 DPT={p} WINDOW=1024 SYN")
    con.commit()


def _fail(con, ip, ts, n=12):
    for i in range(n):
        triage.ingest(con, "journald", "h", ts, f"Failed password for root from {ip} port {1000 + i} ssh2")
    con.commit()


def _inc(con, kind="port_scan"):
    return con.execute("SELECT * FROM incidents WHERE kind=? ORDER BY id DESC LIMIT 1", (kind,)).fetchone()


# ------------------------------------ regra ------------------------------------
@pytest.mark.parametrize("linha", [
    REAL_CLOSE,
    f"Connection closed by {IP} port 5 [preauth]",
    f"Connection reset by {IP} port 5 [preauth]",
    f"banner exchange: Connection from {IP} port 5: invalid format",
    f"Did not receive identification string from {IP} port 5",
])
def test_linhas_de_sondagem(linha):
    c = triage.classify_line(linha)
    assert (c["event_type"], c["label"], c["src_ip"], c["unit"]) == ("ssh_probe", "minor", IP, "sshd")


@pytest.mark.parametrize("linha", [
    REAL_KEX,                                                           # sem IP: fica como other
    f"Connection closed by authenticating user root {IP} port 5 [preauth]",  # tentativa de login, não sondagem
    f"Connection closed by invalid user admin {IP} port 5 [preauth]",
    f"Disconnected from user opad {IP} port 5",
])
def test_nao_e_sondagem(linha):
    assert triage.classify_line(linha)["event_type"] != "ssh_probe"


def test_sondagem_nao_conta_como_forca_bruta(con):
    _fail(con, IP, NOW - 60, n=9)
    _probe(con, IP, NOW - 60, n=4)       # 9 falhas + 4 sondagens: nada de ssh_bruteforce nem service_probe
    assert triage.open_incidents(con, now=NOW) == []


# ------------------------------- agravante: port_scan -------------------------------
def test_port_scan_com_sondagem_sobe_um_nivel(con):
    _scan(con, IP, NOW - 60)
    _probe(con, IP, NOW - 50)
    triage.open_incidents(con, now=NOW)
    inc = _inc(con)
    assert inc["severity"] == "high"                       # medium (12 portas) + agravante
    assert inc["n_events"] == 12                           # a sondagem não infla a contagem
    assert "agravante: sondou serviços abertos 1 vez(es)" in inc["summary"]
    assert con.execute("SELECT count(*) FROM audit_log WHERE event='incident_aggravated'").fetchone()[0] == 1


def test_port_scan_sem_sondagem_nao_muda(con):
    _scan(con, IP, NOW - 60)
    _probe(con, "203.0.113.9", NOW - 50)                   # outro IP
    triage.open_incidents(con, now=NOW)
    inc = _inc(con)
    assert inc["severity"] == "medium" and "agravante" not in inc["summary"]


@pytest.mark.parametrize("antes,agrava", [(30 * 60, True), (59 * 60, True), (61 * 60, False)])
def test_janela_de_60_min_antes(con, antes, agrava):
    _probe(con, IP, NOW - 60 - antes)
    _scan(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    assert (_inc(con)["severity"] == "high") is agrava


def test_sondagem_depois_que_a_varredura_acabou_nao_agrava(con):
    """Novo dono do IP (DHCP/CGNAT) sondando horas depois não agrava o incidente antigo ainda ativo."""
    _scan(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    later = NOW + 2 * H
    _probe(con, IP, later)
    triage.apply_recon(con, now=later)
    assert _inc(con)["severity"] == "medium"


def test_agravante_e_idempotente(con):
    _scan(con, IP, NOW - 60)
    _probe(con, IP, NOW - 50, n=3)
    for t in (NOW, NOW + 10, NOW + 20):
        triage.open_incidents(con, now=t)
    inc = _inc(con)
    assert inc["severity"] == "high" and inc["summary"].count("agravante") == 1


def test_agravante_sobrevive_a_atualizacao_da_varredura(con):
    _scan(con, IP, NOW - 60)
    _probe(con, IP, NOW - 50)
    triage.open_incidents(con, now=NOW)
    _scan(con, IP, NOW + 30, ports=range(100, 110))       # mais portas: o detector reescreve severidade e resumo
    triage.open_incidents(con, now=NOW + 60)
    inc = _inc(con)
    assert inc["severity"] == "high" and "22 portas distintas" in inc["summary"] and "agravante" in inc["summary"]


# ----------------------------- agravante: ssh_bruteforce -----------------------------
def test_forca_bruta_precedida_de_sondagem_sobe(con):
    _probe(con, IP, NOW - 20 * 60)
    _fail(con, IP, NOW - 60)
    triage.open_incidents(con, now=NOW)
    inc = _inc(con, "ssh_bruteforce")
    assert inc["severity"] == "high" and "antes do ataque" in inc["summary"]


def test_preauth_durante_a_forca_bruta_nao_agrava(con):
    """O próprio hydra fecha conexões em preauth: isso não pode agravar o ataque que o gerou."""
    _fail(con, IP, NOW - 60)
    _probe(con, IP, NOW - 30, n=5)
    triage.open_incidents(con, now=NOW)
    assert _inc(con, "ssh_bruteforce")["severity"] == "medium"
    assert _inc(con, "service_probe") is None               # nem vira incidente próprio: há ataque ativo do IP


# ----------------------------------- service_probe -----------------------------------
def test_sondagem_repetida_abre_service_probe(con):
    _probe(con, IP, NOW - 60, n=4)
    assert triage.open_incidents(con, now=NOW) == []        # 4: abaixo do limiar
    _probe(con, IP, NOW - 30)
    ids = triage.open_incidents(con, now=NOW)
    assert len(ids) == 1
    inc = _inc(con, "service_probe")
    assert (inc["severity"], inc["n_events"], inc["src_ip"]) == ("medium", 5, IP)
    _probe(con, IP, NOW + 10, n=3)                          # mesma sondagem em andamento: anexa
    assert triage.open_incidents(con, now=NOW + 20) == []
    assert _inc(con, "service_probe")["n_events"] == 8


def test_sondagem_unica_do_nmap_sv_nao_abre_nada(con):
    """O caso medido na placa: um `nmap -sV` deixa uma sondagem. Sozinha, não é incidente (limite documentado)."""
    triage.ingest(con, "journald", "h", NOW - 5, REAL_KEX)
    triage.ingest(con, "journald", "h", NOW - 5, REAL_CLOSE)
    con.commit()
    assert triage.open_incidents(con, now=NOW) == []


@pytest.mark.parametrize("n,ok", [(5, False), (9, False), (10, True)])
def test_service_probe_so_bloqueia_com_10_eventos(con, n, ok):
    d = G.Decision(action="block_ip", target=IP, confidence=0.95, reason="x")
    why = G.validate_decision(d, con=con, evidence_ids=set(), evidence_ips={IP}, n_events=n, kind="service_probe")
    assert (why is None) is ok
    if not ok:
        assert "poucos eventos" in why


# -------------------------------------- prompt --------------------------------------
def test_cabecalho_sem_sondagem_e_identico_ao_da_u3():
    inc = {"id": 1, "kind": "port_scan", "severity": "medium", "src_ip": IP, "n_events": 12}
    ctx = G._build_context(inc, [], [])
    assert ctx.startswith(f"Incidente 1: port_scan sev=medium ip={IP} n_eventos=12\n<evidence>")


def test_cabecalho_com_sondagem_traz_o_agravante():
    inc = {"id": 1, "kind": "port_scan", "severity": "high", "src_ip": IP, "n_events": 12, "n_probes": 2}
    assert "n_eventos=12 agravante=sondagem_de_servico(2)\n" in G._build_context(inc, [], [])
