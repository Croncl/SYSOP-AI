#!/usr/bin/env python3
# SYSOP-AI — ALVO ao vivo (Terminal 2). Feed em tempo real: as linhas reais do SSH/UFW aparecem conforme o
# ataque chega e, quando o CODIGO detecta, salta um banner de INCIDENTE. Roda como 'sysop' (le journal e banco).
import os, sqlite3, subprocess, select, time, sys
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass

DB = os.environ.get("SYSOP_DB", "/var/lib/sysopai/sysop.db")
R="\033[0m"; B="\033[1m"; DIM="\033[2m"
RED="\033[91m"; YEL="\033[93m"; GRN="\033[92m"; CYN="\033[96m"; MAG="\033[95m"; GRY="\033[90m"
SEV={"critical":RED+B,"high":RED,"medium":YEL,"low":GRN}
KIND={"ssh_bruteforce":"FORCA BRUTA SSH","port_scan":"VARREDURA DE PORTAS",
      "service_probe":"SONDAGEM DE SERVICO","post_login_activity":"ATIVIDADE POS-LOGIN"}

def tag(msg):
    if "Invalid user" in msg or "Failed password" in msg: return RED,"ATAQUE SSH   "
    if "[UFW BLOCK" in msg:                                return YEL,"VARREDURA    "
    if "Connection closed" in msg or "Connection reset" in msg: return CYN,"SONDAGEM     "
    if "Accepted" in msg or "session opened" in msg:       return GRN,"LOGIN OK     "
    if "session closed" in msg:                            return GRY,"logout       "
    return "", "evento       "

def ro():
    c=sqlite3.connect(f"file:{DB}?mode=ro",uri=True,timeout=5); c.row_factory=sqlite3.Row; return c

def maxid(c,t):
    try: return c.execute(f"SELECT COALESCE(MAX(id),0) FROM {t}").fetchone()[0]
    except sqlite3.Error: return 0

def inc_banner(r):
    col=SEV.get(r["severity"],""); kind=KIND.get(r["kind"],r["kind"])
    line=f"INCIDENTE #{r['id']}  {kind}  ip={r['src_ip'] or '-'}  eventos={r['n_events']}  sev={r['severity']}"
    bar="="*len(line)
    print(f"\n{col}  +={bar}=+{R}")
    print(f"{col}  | {B}DETECTADO:{R}{col} {line} |{R}")
    print(f"{col}  +={bar}=+{R}\n")

def act_line(r):
    st=r["status"]
    if st in ("proposed","pending"):
        print(f"  {MAG}>> LLM propos:{R} {r['tool']} (conf {r['confidence']}) — {YEL}aguardando aprovacao humana{R}")
    elif st in ("executed","verified"):
        print(f"  {GRN}>> ACAO #{r['id']} {st}:{R} {r['tool']} {GRN}(bloqueio aplicado){R}")
    elif st=="failed":
        print(f"  {RED}>> ACAO #{r['id']} FALHOU:{R} {r['tool']}")

def header():
    print("\033[2J\033[H",end="")
    print(f"{B}{CYN}  SYSOP-AI :: ALVO AO VIVO (Orange Pi 4 Pro){R}")
    print(f"{DIM}  feed do journal + deteccao do codigo. {RED}ATAQUE SSH{DIM}  {YEL}VARREDURA{DIM}  {CYN}SONDAGEM{DIM}  {GRN}LOGIN OK{R}")
    print(f"{DIM}  {'-'*72}{R}")

def main():
    header()
    c=ro(); last_inc=maxid(c,"incidents"); last_act=maxid(c,"agent_actions"); c.close()
    # mostra incidentes/acoes ja existentes como contexto inicial
    c=ro()
    for r in c.execute("SELECT id,kind,severity,src_ip,n_events FROM incidents ORDER BY id DESC LIMIT 3").fetchall()[::-1]:
        print(f"  {DIM}(historico){R} incidente #{r['id']} {KIND.get(r['kind'],r['kind'])} ip={r['src_ip'] or '-'} eventos={r['n_events']}")
    c.close()
    print(f"{DIM}  ---- aguardando ataques (dispare no Terminal 1) ----{R}")
    p=subprocess.Popen(["journalctl","-f","-o","cat","--no-pager","-t","sshd","-t","sudo","-t","kernel"],
                       stdout=subprocess.PIPE,text=True,bufsize=1)
    last_poll=0.0
    try:
        while True:
            rl,_,_=select.select([p.stdout],[],[],1.0)
            if rl:
                msg=p.stdout.readline()
                if not msg: break
                msg=msg.rstrip()
                if "sudo:session" in msg or "pam_unix(sudo" in msg:
                    continue   # ruido do proprio 'ip netns exec' (sudo), nao e o ataque
                if any(k in msg for k in ("Invalid user","Failed password","Connection closed","Connection reset",
                                          "Accepted","session opened","session closed","[UFW BLOCK")):
                    col,lb=tag(msg)
                    print(f"  {GRY}{time.strftime('%H:%M:%S')}{R} {col}{lb}{R} {msg[:90]}")
            now=time.time()
            if now-last_poll>=1.5:
                last_poll=now
                try:
                    c=ro()
                    for r in c.execute("SELECT id,kind,severity,src_ip,n_events FROM incidents WHERE id>? ORDER BY id",(last_inc,)):
                        inc_banner(r); last_inc=r["id"]
                    for r in c.execute("SELECT id,tool,confidence,status FROM agent_actions WHERE id>? ORDER BY id",(last_act,)):
                        act_line(r); last_act=r["id"]
                    c.close()
                except sqlite3.Error: pass
    except KeyboardInterrupt:
        pass
    finally:
        if p.poll() is None: p.terminate()

if __name__=="__main__":
    main()
