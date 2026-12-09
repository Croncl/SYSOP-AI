#!/usr/bin/env python3
# SYSOP-AI — painel de detecção ao vivo (O3). Lê /var/lib/sysopai/sysop.db em modo leitura e
# redesenha a cada 2 s: eventos brutos recentes, incidentes detectados pelo código (triagem) e
# ações propostas/aprovadas pelo agente. Roda como o usuário de serviço 'sysop' (quem lê o banco).
# Sem dependências externas: só ANSI.
import os
import sqlite3
import time

DB = os.environ.get("SYSOP_DB", "/var/lib/sysopai/sysop.db")
R = "\033[0m"; B = "\033[1m"; DIM = "\033[2m"
RED = "\033[91m"; YEL = "\033[93m"; GRN = "\033[92m"; CYN = "\033[96m"; MAG = "\033[95m"; GRY = "\033[90m"

SEV = {"critical": RED + B, "high": RED, "medium": YEL, "low": GRN}
LAB = {"critical": RED + B, "bruteforce": RED, "minor": YEL, "normal": GRY}
KIND_PT = {"ssh_bruteforce": "forca bruta SSH", "port_scan": "varredura de portas",
           "service_probe": "sondagem de servico", "post_login_activity": "atividade pos-login"}


def hora(ts):
    return time.strftime("%H:%M:%S", time.localtime(int(ts))) if ts else "--:--:--"


def connect():
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    return con


def draw(con):
    now = int(time.time())
    out = ["\033[H\033[2J"]  # home + clear
    out.append(f"{B}{CYN}  SYSOP-AI — DETECCAO AO VIVO NO ALVO (opad-master){R}   {DIM}{time.strftime('%d/%m %H:%M:%S')}{R}")
    out.append(f"{DIM}  {'-'*74}{R}")

    # --- Eventos brutos recentes (o que o coletor gravou do journal) ---
    out.append(f"{B}  EVENTOS BRUTOS (coletor: journald -> SQLite){R}")
    rows = con.execute(
        "SELECT ts,source,event_type,src_ip,label FROM raw_events "
        "WHERE ts>=? ORDER BY id DESC LIMIT 8", (now - 1800,)).fetchall()
    if not rows:
        out.append(f"{GRY}    (sem eventos relevantes nos ultimos 30 min){R}")
    for r in reversed(rows):
        c = LAB.get(r["label"], "")
        ip = (r["src_ip"] or "-")[:15]
        out.append(f"    {GRY}{hora(r['ts'])}{R} {r['source']:<8} {c}{(r['event_type'] or '')[:26]:<26}{R} "
                   f"{ip:<15} {c}{r['label']}{R}")

    # --- Incidentes (agregacao deterministica por codigo, NAO por LLM) ---
    out.append("")
    out.append(f"{B}  INCIDENTES DETECTADOS (regras + SQL){R}")
    incs = con.execute(
        "SELECT id,opened_at,kind,severity,src_ip,n_events,status FROM incidents "
        "WHERE opened_at>=? ORDER BY id DESC LIMIT 8", (now - 3600,)).fetchall()
    if not incs:
        out.append(f"{GRY}    (nenhum incidente aberto na ultima hora){R}")
    for r in incs:
        sc = SEV.get(r["severity"], "")
        kind = KIND_PT.get(r["kind"], r["kind"])
        dot = f"{RED}#{R}" if r["severity"] in ("high", "critical") else f"{YEL}#{R}"
        out.append(f"    {dot}{r['id']:<3} {sc}{kind:<20}{R} ip={(r['src_ip'] or '-'):<13} "
                   f"eventos={r['n_events']:<3} {sc}sev={r['severity']:<8}{R} {DIM}{r['status']}{R}")

    # --- Acoes do agente (LLM propoe; ban exige aprovacao humana) ---
    out.append("")
    out.append(f"{B}  ACOES DO AGENTE (LLM propoe 1 acao; ban so apos aprovacao humana){R}")
    acts = con.execute(
        "SELECT id,incident_id,tool,confidence,status,approved_by,verified FROM agent_actions "
        "ORDER BY id DESC LIMIT 5").fetchall()
    if not acts:
        out.append(f"{GRY}    (nenhuma acao ainda — rode a cadeia do ban no painel da esquerda [9]){R}")
    for r in acts:
        st = r["status"]
        col = {"pending": YEL, "approved": CYN, "executed": GRN, "verified": GRN + B,
               "proposed": DIM, "rejected": GRY, "failed": RED}.get(st, "")
        conf = f"{r['confidence']:.2f}" if r["confidence"] is not None else "-"
        who = f" por {r['approved_by']}" if r["approved_by"] else ""
        chk = f" {GRN}[verificado]{R}" if r["verified"] else ""
        out.append(f"    #{r['id']:<3} inc={str(r['incident_id'] or '-'):<3} {MAG}{r['tool']:<16}{R} "
                   f"conf={conf} {col}{st}{R}{who}{chk}")

    out.append("")
    out.append(f"{DIM}  Gabarito (Tabela 5 do artigo): forca bruta >=10 eventos detecta; <10 nao. "
               f"Varredura depende do log do UFW. Benigno nunca alarma.{R}")
    print("\n".join(out), flush=True)


def main():
    while True:
        try:
            con = connect()
            draw(con)
            con.close()
        except sqlite3.Error as e:
            print(f"\033[H\033[2J  aguardando o banco do servico... ({type(e).__name__}: {e})", flush=True)
        time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
