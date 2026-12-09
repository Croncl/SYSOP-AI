#!/usr/bin/env bash
# SYSOP-AI — lancador da demonstracao (roda NA PLACA, opad). Sobe o laboratorio e abre a tela dividida:
#   esquerda = painel de ataque | direita-cima = journal ao vivo | direita-baixo = deteccao ao vivo
# Do notebook, chame com: bash lab/demo/run-demo.sh
set -uo pipefail

REPO=${REPO:-/home/projetos/SYSOP-AI}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SES=sysopdemo
B="\033[1m"; R="\033[0m"; GRN="\033[92m"; YEL="\033[93m"; RED="\033[91m"; DIM="\033[2m"

say() { echo -e "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "falta '$1' na placa (sudo apt install $1)"; exit 1; }; }
need tmux; need nmap; need ip

say "${B}== SYSOP-AI :: preparando a demonstracao ==${R}"

# 1) preparacao (coletor, agente parado, fail2ban sem auto-ban, netns) — idempotente
bash "$HERE/setup.sh" || { say "${RED}  falha no setup (veja lab/RUNBOOK_LAB.md).${R}"; exit 1; }

# LLM e UFW: so informativo
code=$(curl -s -m3 -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/health 2>/dev/null || echo 000)
[ "$code" = 200 ] && say "  LLM (no Plan): ${GRN}ok${R}" || say "  LLM: ${YEL}sem resposta (a cadeia do ban [9] pode falhar)${R}"
if systemctl is-active --quiet ufw; then
  say "  UFW: ${GRN}ativo${R} (varredura detectavel)"
else
  say "  UFW: ${YEL}unidade 'failed'${R} — as regras seguem no kernel; a varredura normalmente detecta mesmo assim."
fi

# 2) tela dividida
tmux kill-session -t "$SES" 2>/dev/null || true
tmux new-session -d -s "$SES" -x "$(tput cols)" -y "$(tput lines)"
tmux set -t "$SES" -g mouse on >/dev/null 2>&1 || true

# painel esquerdo: controle de ataque
tmux send-keys -t "$SES" "bash '$HERE/control.sh'" C-m
# divide: direita
tmux split-window -h -t "$SES" -p 58
# direita-cima: journal ao vivo (opad esta em systemd-journal: sem sudo)
JQ="journalctl -f -o short-iso -n 15 -t sshd -t sudo -t kernel"
GREP="grep --line-buffered -E 'Invalid user|Failed password|Accepted|Connection closed|session opened|session closed|\\[UFW'"
tmux send-keys -t "$SES" "clear; echo '== ALVO: JOURNAL AO VIVO (sshd / UFW) =='; $JQ | $GREP" C-m
# direita-baixo: deteccao ao vivo (lido como sysop)
tmux split-window -v -t "$SES" -p 62
tmux send-keys -t "$SES" "sudo -u sysop '$REPO/venv/bin/python' '$HERE/watch.py'" C-m

tmux select-pane -t "$SES".0
say "${B}  pronto. Abrindo a tela... (Ctrl-b d para sair do tmux; depois: bash lab/demo/stop-demo.sh)${R}"
sleep 1
tmux attach -t "$SES"
