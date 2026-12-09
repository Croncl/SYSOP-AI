#!/usr/bin/env python3
# SYSOP-AI :: leitor remoto do painel visual.
# Roda NA PLACA, como 'sysop', enviado pelo painel.py via SSH (nada e instalado na placa).
# SOMENTE LEITURA: segue o journal e le o banco em modo read-only. Escreve uma linha JSON por evento no stdout.
import os, re, sys, json, time, sqlite3, subprocess, select, urllib.request

DB = os.environ.get("SYSOP_DB", "/var/lib/sysopai/sysop.db")
WINDOW = 600  # janela da triagem (10 min), igual a triage.py

KEYS = ("Invalid user", "Failed password", "Connection closed", "Connection reset", "Accepted",
        "session opened", "session closed", "[UFW BLOCK", "Did not receive identification",
        "banner exchange", "new user: name=", "to group 'sudo'", "delete user")
RX_IP = re.compile(r"(?:from|by|SRC=)\s*(\d{1,3}(?:\.\d{1,3}){3})")
RX_USER = re.compile(r"(?:name=|add '|delete user '|Invalid user|Failed password for(?: invalid user)?|Accepted \S+ for)\s+(\S*)")
RX_DPT = re.compile(r"\bDPT=(\d{1,5})\b")
RX_PROTO = re.compile(r"\bPROTO=(\w+)")


def out(o):
    sys.stdout.write(json.dumps(o, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def ro():
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def classify(msg):
    if "new user: name=" in msg: return "account_new"
    if "to group 'sudo'" in msg: return "account_priv"
    if "delete user" in msg: return "account_del"
    if "Invalid user" in msg: return "ssh_invalid_user"
    if "Failed password" in msg: return "ssh_fail"
    if "[UFW BLOCK" in msg: return "ufw_block"
    if "Accepted" in msg: return "ssh_ok"
    if "session opened" in msg: return "session_open"
    if "session closed" in msg: return "session_close"
    return "ssh_probe"  # Connection closed/reset, banner, identification


def log_event(msg):
    ip = RX_IP.search(msg); us = RX_USER.search(msg); dp = RX_DPT.search(msg); pr = RX_PROTO.search(msg)
    out({"t": "log", "ts": time.time(), "kind": classify(msg), "ip": ip.group(1) if ip else None,
         "user": us.group(1) if us else None, "dpt": dp.group(1) if dp else None,
         "proto": pr.group(1) if pr else None, "raw": msg[:400]})


def rows(c, sql, args=()):
    try:
        return [dict(r) for r in c.execute(sql, args)]
    except sqlite3.Error as e:
        out({"t": "warn", "msg": f"consulta falhou: {e}"})
        return []


def counters(c, now):
    """Contagem por IP na janela de 10 min: quanto falta para cada regra disparar."""
    agg = {}
    for r in rows(c, "SELECT src_ip, event_type, count(*) n FROM raw_events WHERE ts>=? AND src_ip IS NOT NULL "
                     "AND event_type IN ('ssh_fail','ssh_invalid_user','ssh_probe') GROUP BY 1,2", (now - WINDOW,)):
        a = agg.setdefault(r["src_ip"], {"brute": 0, "ports": 0, "probe": 0})
        if r["event_type"] == "ssh_probe": a["probe"] += r["n"]
        else: a["brute"] += r["n"]
    ports = {}
    for r in rows(c, "SELECT src_ip, raw FROM raw_events WHERE ts>=? AND event_type='ufw_block' AND src_ip IS NOT NULL "
                     "ORDER BY id DESC LIMIT 5000", (now - WINDOW,)):
        m = RX_DPT.search(r["raw"] or "")
        if m: ports.setdefault(r["src_ip"], set()).add(m.group(1))
    for ip, s in ports.items():
        agg.setdefault(ip, {"brute": 0, "ports": 0, "probe": 0})["ports"] = len(s)
    return agg


def health():
    h = {"t": "health"}
    try:
        h["collector"] = subprocess.run(["systemctl", "is-active", "sysopai-collector"], capture_output=True,
                                        text=True, timeout=5).stdout.strip() or "?"
    except Exception:
        h["collector"] = "?"
    try:
        h["llm"] = urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=3).status == 200
    except Exception:
        h["llm"] = False
    try:
        c = ro(); h["events_10min"] = c.execute("SELECT count(*) FROM raw_events WHERE ts>=?",
                                                 (int(time.time()) - WINDOW,)).fetchone()[0]; c.close()
    except Exception:
        pass
    out(h)


def main():
    out({"t": "hello", "host": os.uname().nodename, "db": DB, "ts": time.time()})
    seen_inc, seen_act, last_cnt = {}, {}, None
    last_audit = 0
    try:
        c = ro()
        mx = c.execute("SELECT COALESCE(MAX(id),0) FROM audit_log").fetchone()[0]
        last_audit = max(0, mx - 40)  # contexto inicial: ultimas 40 linhas da trilha
        c.close()
    except sqlite3.Error as e:
        out({"t": "warn", "msg": f"banco indisponivel: {e}"})

    p = subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "cat", "--no-pager", "-t", "sshd", "-t", "kernel",
                          "-t", "useradd", "-t", "usermod", "-t", "userdel"],
                         stdout=subprocess.PIPE, text=True, bufsize=1, errors="replace")
    last_poll = last_health = 0.0
    try:
        while True:
            rl, _, _ = select.select([p.stdout], [], [], 0.5)
            if rl:
                msg = p.stdout.readline()
                if not msg:
                    out({"t": "warn", "msg": "journalctl encerrou"}); break
                msg = msg.rstrip()
                if "sudo:session" in msg or "pam_unix(sudo" in msg:
                    continue
                if any(k in msg for k in KEYS):
                    log_event(msg)
            now = time.time()
            if now - last_poll >= 1.0:
                last_poll = now
                try:
                    c = ro()
                    for r in rows(c, "SELECT * FROM incidents ORDER BY id DESC LIMIT 25")[::-1]:
                        sig = (r["status"], r["n_events"], r["severity"], r["summary"])
                        if seen_inc.get(r["id"]) != sig:
                            seen_inc[r["id"]] = sig; out({"t": "incident", **r})
                    for r in rows(c, "SELECT * FROM agent_actions ORDER BY id DESC LIMIT 25")[::-1]:
                        sig = (r["status"], r["verified"], r["result"])
                        if seen_act.get(r["id"]) != sig:
                            seen_act[r["id"]] = sig; out({"t": "action", **r})
                    for r in rows(c, "SELECT * FROM audit_log WHERE id>? ORDER BY id LIMIT 200", (last_audit,)):
                        last_audit = r["id"]; out({"t": "audit", **r})
                    cnt = counters(c, int(now))
                    if cnt != last_cnt:
                        last_cnt = cnt; out({"t": "counters", "window": WINDOW, "ips": cnt})
                    c.close()
                except sqlite3.Error as e:
                    out({"t": "warn", "msg": f"banco: {e}"})
            if now - last_health >= 10:
                last_health = now; health()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
    finally:
        if p.poll() is None: p.terminate()


if __name__ == "__main__":
    main()
