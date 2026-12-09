#!/usr/bin/env python3
"""SYSOP-AI :: painel visual da demonstracao.

Roda no NOTEBOOK (Linux, macOS ou Windows; so biblioteca padrao do Python 3.8+).
Abre uma sessao SSH ate a placa, executa la o remote_agent.py (somente leitura, como 'sysop')
e retransmite os eventos para o navegador em http://127.0.0.1:8787 .

Uso:
    python3 painel.py                       # usa o alias "opad" do ~/.ssh/config
    python3 painel.py --host opad@192.168.0.6
    python3 painel.py --simular             # ensaio sem a placa (dados de mentira, marcados como SIMULACAO)
"""
import argparse, base64, json, os, queue, random, re, secrets, subprocess, sys, threading, time, webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = "/home/projetos/SYSOP-AI"

clients, clients_lock = [], threading.Lock()
history = deque(maxlen=3000)  # reenviado a quem abre a pagina depois
TOKEN = secrets.token_hex(16)
ever_opened = threading.Event()   # a pagina chegou a abrir pelo menos uma vez
last_empty = [None]               # desde quando nao ha nenhuma aba aberta  # so a pagina servida por nos conhece: outro site nao consegue clicar por voce
CFG = {}
job_lock = threading.Lock()
sim_approve = threading.Event()


def publish(obj):
    line = json.dumps(obj, ensure_ascii=False)
    with clients_lock:
        history.append(line)
        for q in list(clients):
            try: q.put_nowait(line)
            except queue.Full: pass


def link(state, msg=""):
    publish({"t": "link", "state": state, "msg": msg, "ts": time.time()})


# ---------------------------------------------------------------- ponte SSH
def ssh_loop(host, python):
    code = open(os.path.join(HERE, "remote_agent.py"), "rb").read()
    b64 = base64.b64encode(code).decode()
    remote = f"sudo -n -u sysop {python} -u -c \"import base64;exec(base64.b64decode('{b64}'))\""
    cmd = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
           "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", host, remote]
    delay = 2
    while True:
        link("connecting", f"ssh {host}")
        t0 = time.time()
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True, encoding="utf-8", errors="replace", bufsize=1)
        except FileNotFoundError:
            link("error", "comando 'ssh' nao encontrado no notebook"); time.sleep(10); continue
        errs = deque(maxlen=5)
        threading.Thread(target=lambda: [errs.append(l.strip()) for l in p.stderr], daemon=True).start()
        first = True
        for line in p.stdout:
            line = line.strip()
            if not line.startswith("{"): continue
            if first:
                link("up", host); first = False; delay = 2
            try: publish(json.loads(line))
            except json.JSONDecodeError: pass
        p.wait()
        err = " | ".join(errs) or f"ssh saiu com codigo {p.returncode}"
        if "a password is required" in err or "sudo:" in err:
            err += "  -> rode o install.sh na placa (TUTORIAL item 4)"
        link("down", err)
        if time.time() - t0 > 30: delay = 2
        time.sleep(delay); delay = min(delay * 2, 30)


# ---------------------------------------------------------------- simulacao (ensaio sem a placa)
def sim_loop():
    link("up", "SIMULACAO (sem placa)")
    publish({"t": "hello", "host": "SIMULACAO", "db": "-", "ts": time.time(), "sim": True})
    inc_id, act_id, aud_id = 40, 30, 500
    cnt = {}

    def health():
        publish({"t": "health", "collector": "active", "llm": True, "events_10min": sum(
            v["brute"] + v["probe"] + v["ports"] for v in cnt.values())})

    def audit(actor, event, detail):
        nonlocal aud_id
        aud_id += 1
        publish({"t": "audit", "id": aud_id, "ts": int(time.time()), "actor": actor, "event": event,
                 "detail": json.dumps(detail)})

    def counters():
        publish({"t": "counters", "window": 600, "ips": cnt})

    def incident(**kw):
        publish({"t": "incident", "closed_at": None, "first_ts": int(time.time()) - 20,
                 "last_ts": int(time.time()), **kw})

    while True:
        cnt.clear(); counters(); health(); time.sleep(3)
        # 1) forca bruta SSH
        ip = "10.99.0.11"; now = int(time.time())
        for i, u in enumerate(["admin", "root", "test", "oracle", "ubuntu", "pi", "guest", "ftp", "user",
                               "postgres", "git", "deploy"]):
            publish({"t": "log", "ts": time.time(), "kind": "ssh_invalid_user", "ip": ip, "user": u, "dpt": None,
                     "proto": None, "raw": f"Invalid user {u} from {ip} port {40000 + i}"})
            cnt.setdefault(ip, {"brute": 0, "ports": 0, "probe": 0})["brute"] += 1; counters()
            if cnt[ip]["brute"] == 10:
                inc_id += 1
                incident(id=inc_id, opened_at=now, kind="ssh_bruteforce", severity="medium", src_ip=ip,
                         n_events=10, status="open", summary=f"10 falhas de autenticacao de {ip} em 10 min")
                audit("collector", "incident_opened", {"id": inc_id, "kind": "ssh_bruteforce", "ip": ip, "n": 10})
                brute_inc = inc_id
            elif cnt[ip]["brute"] > 10:
                incident(id=brute_inc, opened_at=now, kind="ssh_bruteforce", severity="medium", src_ip=ip,
                         n_events=cnt[ip]["brute"], status="open",
                         summary=f"{cnt[ip]['brute']} falhas de autenticacao de {ip} (ataque em andamento)")
                audit("collector", "incident_updated", {"id": brute_inc, "ip": ip, "n": cnt[ip]["brute"]})
            time.sleep(1.2)
        time.sleep(3)
        # 2) varredura de portas
        ip2 = "10.99.0.12"
        for port in random.sample(range(1, 101), 14):
            publish({"t": "log", "ts": time.time(), "kind": "ufw_block", "ip": ip2, "user": None, "dpt": str(port),
                     "proto": "TCP", "raw": f"[UFW BLOCK] IN=veth0 SRC={ip2} DST=10.99.0.1 PROTO=TCP DPT={port} SYN"})
            cnt.setdefault(ip2, {"brute": 0, "ports": 0, "probe": 0})["ports"] += 1; counters()
            if cnt[ip2]["ports"] == 10:
                inc_id += 1
                incident(id=inc_id, opened_at=now, kind="port_scan", severity="medium", src_ip=ip2, n_events=10,
                         status="open", summary=f"{ip2} bateu em 10 portas distintas bloqueadas")
                audit("collector", "incident_opened", {"id": inc_id, "kind": "port_scan", "ip": ip2, "n": 10})
            time.sleep(0.5)
        health(); time.sleep(3)
        # 2b) sondagem de versao (banner grabbing do SSH)
        ip3 = "10.99.0.13"
        for i in range(6):
            publish({"t": "log", "ts": time.time(), "kind": "ssh_probe", "ip": ip3, "user": None, "dpt": None, "proto": None,
                     "raw": f"Connection closed by {ip3} port {51000 + i} [preauth]"})
            cnt.setdefault(ip3, {"brute": 0, "ports": 0, "probe": 0})["probe"] += 1; counters()
            if cnt[ip3]["probe"] == 5:
                inc_id += 1
                incident(id=inc_id, opened_at=now, kind="service_probe", severity="low", src_ip=ip3, n_events=5,
                         status="open", summary=f"{ip3} sondou o SSH 5 vezes sem tentar login")
                audit("collector", "incident_opened", {"id": inc_id, "kind": "service_probe", "ip": ip3, "n": 5})
            time.sleep(1.5)
        health(); time.sleep(3)
        # 3) cadeia do ban: LLM propoe -> humano aprova -> executa -> verifica
        audit("agent", "plan_decision", {"incident": brute_inc, "tool": "ban_ip_fail2ban", "confidence": 0.95})
        incident(id=brute_inc, opened_at=now, kind="ssh_bruteforce", severity="medium", src_ip=ip, n_events=12,
                 status="pending_approval", summary=f"12 falhas de autenticacao de {ip}")
        act_id += 1
        a = {"t": "action", "id": act_id, "ts": int(time.time()), "incident_id": brute_inc, "tool": "ban_ip_fail2ban",
             "args_json": json.dumps({"ip": ip, "jail": "sshd"}), "confidence": 0.95,
             "reason": "Muitas tentativas com usuarios inexistentes a partir do mesmo IP: forca bruta.",
             "status": "pending", "approved_by": None, "approved_at": None, "result": None, "verified": None}
        publish(a); audit("agent", "action_proposed", {"action": act_id, "tool": "ban_ip_fail2ban", "ip": ip})
        sim_approve.clear(); sim_approve.wait(90)  # clique em Aprovar no painel (ou segue sozinho em 90 s)
        a.update(status="approved", approved_by="admin:opad", approved_at=int(time.time())); publish(dict(a))
        time.sleep(3)
        a.update(status="executed", result="fail2ban: ban 10.99.0.11 (sshd)"); publish(dict(a))
        audit("agent", "action_executed", {"action": act_id, "tool": "ban_ip_fail2ban", "ip": ip})
        time.sleep(2)
        a.update(status="verified", verified=1, result="IP consta em fail2ban-client get sshd banip"); publish(dict(a))
        incident(id=brute_inc, opened_at=now, kind="ssh_bruteforce", severity="medium", src_ip=ip, n_events=12,
                 status="mitigated", summary=f"12 falhas de autenticacao de {ip} - bloqueado")
        time.sleep(15)



# ---------------------------------------------------------------- comandos (botoes do painel)
def job(name, steps):
    """Roda comandos na placa via SSH, um de cada vez, e publica o andamento no painel."""
    if not job_lock.acquire(blocking=False):
        return False
    def run():
        try:
            publish({"t": "job", "name": name, "state": "start", "ts": time.time()})
            for label, remote in steps:
                publish({"t": "job", "name": name, "state": "step", "text": label, "ts": time.time()})
                if CFG.get("sim"):
                    time.sleep(1.5); out, rc = "(simulacao)", 0
                else:
                    r = subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", CFG["host"], remote],
                                       stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                       encoding="utf-8", errors="replace", timeout=900)
                    out, rc = (r.stdout + r.stderr).strip(), r.returncode
                publish({"t": "job", "name": name, "state": "out", "rc": rc, "text": out[-1500:], "ts": time.time()})
                if rc != 0:
                    publish({"t": "job", "name": name, "state": "fail", "ts": time.time()}); return
            publish({"t": "job", "name": name, "state": "done", "ts": time.time()})
        except Exception as e:
            publish({"t": "job", "name": name, "state": "fail", "text": str(e), "ts": time.time()})
        finally:
            job_lock.release()
    threading.Thread(target=run, daemon=True).start()
    return True


def cli(args, as_sysop):
    py = CFG["python"]; repo = CFG["repo"]
    pre = f"sudo -n -u sysop {py}" if as_sysop else py
    return f"cd {repo} && {pre} sysopai/cli.py {args}"


def do_approve(aid):
    if CFG.get("sim"):
        sim_approve.set(); return job(f"aprovar #{aid}", [("aprovacao registrada (simulacao)", "")])
    return job(f"aprovar #{aid}", [
        (f"Aprovando a acao #{aid} como administrador humano (cli.py approve)", cli(f"approve {aid} --yes", False)),
        ("Agente executa o aprovado e verifica (run-once)", cli("run-once --max 5", True)),
    ])


def do_run_agent():
    return job("rodar agente", [("Agente analisa os incidentes abertos; o LLM propoe uma acao (~50 s por incidente)",
                                 cli("run-once --max 5", True))])


# ---------------------------------------------------------------- encerramento automatico
def watchdog(srv, grace):
    """Encerra o painel pouco depois que a ultima aba e fechada (um F5 nao conta: cabe na carencia)."""
    while True:
        time.sleep(1)
        if not ever_opened.is_set():
            continue
        with clients_lock:
            t = last_empty[0] if not clients else None
        if t and time.time() - t >= grace:
            print(f"\n  aba fechada ha {grace}s: encerrando o painel.")
            threading.Thread(target=srv.shutdown, daemon=True).start()
            return


# ---------------------------------------------------------------- escolha do destino
LAN, TS = "opad@192.168.0.6", "opad@100.111.186.82"


def reachable(host):
    try:
        return subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", host, "true"],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=12).returncode == 0
    except Exception:
        return False


def pick_host(host):
    """Testa o destino pedido e, se nao responder, tenta a LAN e o Tailscale.
    Assim o painel funciona tanto num aparelho com Tailscale quanto num so da rede local."""
    for h in [host] + [x for x in (LAN, TS) if x != host]:
        print(f"  testando {h} ...", end=" ", flush=True)
        if reachable(h):
            print("responde."); return h
        print("sem resposta.")
    print(f"  nenhum destino respondeu; seguindo com {host} (o painel continua tentando).")
    return host


# ---------------------------------------------------------------- HTTP
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    def do_POST(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost") or self.headers.get("X-Token") != TOKEN:
            self.send_error(403); return
        n = int(self.headers.get("Content-Length") or 0)
        try: body = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError: body = {}
        if self.path == "/api/approve":
            aid = str(body.get("id", ""))
            if not re.fullmatch(r"\d{1,9}", aid): self.send_error(400); return
            ok = do_approve(int(aid))
        elif self.path == "/api/run-agent":
            ok = do_run_agent()
        else:
            self.send_error(404); return
        self.send_response(202 if ok else 409); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"ok": ok, "msg": "" if ok else "ja existe um comando em andamento"}).encode())

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = open(os.path.join(HERE, "painel.html"), "rb").read().replace(b"__TOKEN__", TOKEN.encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            q = queue.Queue(maxsize=5000)
            with clients_lock:
                backlog = list(history); clients.append(q)
                last_empty[0] = None
            ever_opened.set()
            try:
                for line in backlog:
                    self.wfile.write(f"data: {line}\n\n".encode())
                self.wfile.flush()
                while True:
                    try:
                        line = q.get(timeout=15); self.wfile.write(f"data: {line}\n\n".encode())
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                with clients_lock:
                    if q in clients: clients.remove(q)
                    if not clients: last_empty[0] = time.time()
            return
        self.send_error(404)


def main():
    ap = argparse.ArgumentParser(description="Painel visual do SYSOP-AI (via SSH)")
    ap.add_argument("--host", default="opad", help="destino SSH (padrao: alias 'opad' do ~/.ssh/config)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--python", default=f"{REPO}/venv/bin/python", help="python da placa (o liberado no sudoers)")
    ap.add_argument("--simular", action="store_true", help="ensaio sem a placa (dados simulados)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--keep-alive", action="store_true",
                    help="nao encerrar ao fechar a aba (o padrao e encerrar 30 s depois)")
    ap.add_argument("--grace", type=int, default=30, help="segundos de espera antes de encerrar (padrao: 30)")
    ap.add_argument("--repo", default=REPO)
    a = ap.parse_args()
    if not a.simular:
        a.host = pick_host(a.host)
    CFG.update(host=a.host, python=a.python, repo=a.repo, sim=a.simular)

    target = sim_loop if a.simular else (lambda: ssh_loop(a.host, a.python))
    threading.Thread(target=target, daemon=True).start()
    srv = None
    for port in range(a.port, a.port + 10):
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), H); break
        except OSError as e:
            if e.errno != 98:
                raise
            print(f"  porta {port} ocupada (outro painel ainda aberto?); tentando a proxima...")
    if srv is None:
        print(f"\n  Nenhuma porta livre entre {a.port} e {a.port + 9}.\n"
              f"  Encerre o painel antigo com:  pkill -f 'python3 painel.py'\n")
        return
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{port}"
    fim = "Ctrl+C para sair" if a.keep_alive else f"encerra sozinho {a.grace}s depois de fechar a aba (Ctrl+C tambem)"
    print(f"Painel SYSOP-AI em {url}  ({'SIMULACAO' if a.simular else 'ssh ' + a.host})  - {fim}")
    if not a.keep_alive:
        threading.Thread(target=watchdog, args=(srv, a.grace), daemon=True).start()
    if not a.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    print("\nencerrado.")


if __name__ == "__main__":
    main()
