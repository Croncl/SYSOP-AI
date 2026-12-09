#!/usr/bin/env bash
# SYSOP-AI — inicia a demonstracao A PARTIR DO NOTEBOOK (Debian 13).
# Abre, via SSH/Tailscale, a tela dividida que roda na placa.
#
#   bash run-demo.sh                 # usa o host SSH 'opad' (configure em ~/.ssh/config)
#   HOST=opad bash run-demo.sh       # outro alias/host
set -uo pipefail
HOST=${HOST:-opad}
REPO=${REPO:-/home/projetos/SYSOP-AI}

command -v ssh  >/dev/null || { echo "instale o openssh-client (sudo apt install openssh-client)"; exit 1; }
command -v tmux >/dev/null || echo "aviso: 'tmux' nao e necessario no notebook (a tela roda na placa), ok."

echo "== conectando em '$HOST' (Tailscale/SSH) =="
if ! ssh -o ConnectTimeout=10 -o BatchMode=yes "$HOST" true 2>/dev/null; then
  cat <<EOF
Nao consegui conectar em '$HOST' sem senha. Confira:
  - o Tailscale esta conectado nas duas pontas  (tailscale status)
  - existe o alias no ~/.ssh/config, por exemplo:
        Host opad
            HostName 100.111.186.82
            User opad
            IdentityFile ~/.ssh/id_ed25519
  - a chave foi aceita  (ssh opad true)
EOF
  exit 1
fi

# -t: aloca terminal (tmux precisa); roda o lancador da placa
exec ssh -t "$HOST" "bash '$REPO/lab/demo/demo.sh'"
