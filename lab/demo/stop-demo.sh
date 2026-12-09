#!/usr/bin/env bash
# SYSOP-AI — encerra a demonstracao e restaura o laboratorio (roda NA PLACA, opad).
set -uo pipefail
REPO=${REPO:-/home/projetos/SYSOP-AI}
STASH=/tmp/sysopai-demo-maxretry

tmux kill-session -t sysopdemo 2>/dev/null && echo "tela tmux encerrada" || true

# desbana os IPs da demo (incidentes/auditoria ficam como evidencia: append-only)
for ip in 10.99.0.11 10.99.0.12 10.99.0.13; do
  sudo fail2ban-client set sshd unbanip "$ip" >/dev/null 2>&1 && echo "desbanido $ip" || true
done

# restaura o maxretry do fail2ban ao valor anterior ao setup
old=$(cat "$STASH" 2>/dev/null | tr -dc 0-9); [ -n "$old" ] || old=5
sudo fail2ban-client set sshd maxretry "$old" >/dev/null 2>&1 && echo "fail2ban maxretry restaurado para $old"
rm -f "$STASH"

# derruba o namespace do atacante (e a regra temporaria do UFW, se foi criada)
if ip netns list 2>/dev/null | grep -qw atk; then
  sudo ufw delete allow in on veth-placa to any port 22 proto tcp comment sysopai-demo >/dev/null 2>&1 || true
  sudo ip netns del atk 2>/dev/null || true       # leva junto a veth-atk e, com ela, a veth-placa
  sudo ip link del veth-placa 2>/dev/null || true
  echo "namespace do atacante removido"
fi

echo "restaurado. (o agente automatico continua parado; para religar: sudo systemctl start sysopai-agent.timer)"
