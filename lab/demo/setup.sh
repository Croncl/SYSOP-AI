#!/usr/bin/env bash
# SYSOP-AI — preparacao idempotente da demo (roda NA PLACA). Chamado pelos lancadores.
# Deixa a placa pronta: coletor ativo, agente automatico parado, fail2ban sem auto-ban durante o lab,
# e o namespace do atacante no ar.
set -uo pipefail
REPO=${REPO:-/home/projetos/SYSOP-AI}
STASH=/tmp/sysopai-demo-maxretry
GRN="\033[92m"; YEL="\033[93m"; R="\033[0m"

# coletor: quem grava os eventos do journal no banco
systemctl is-active --quiet sysopai-collector || sudo systemctl start sysopai-collector.service

# agente automatico parado: o LLM so roda quando voce manda (cadeia do ban)
sudo systemctl stop sysopai-agent.timer 2>/dev/null || true

# fail2ban: subir o maxretry para o fail2ban NAO banir o atacante antes do SYSOP-AI (limiar 10) ver o ataque.
# O ban da demo e feito de proposito pelo agente ([9]), com aprovacao humana; isso continua funcionando.
cur=$(sudo fail2ban-client get sshd maxretry 2>/dev/null | tr -dc 0-9)
if [ -n "$cur" ] && [ "$cur" != 1000 ]; then echo "$cur" > "$STASH"; fi
sudo fail2ban-client set sshd maxretry 1000 >/dev/null 2>&1 || true

# namespace do atacante (10.99.0.1 alvo; .11/.12/.13 origens).
# Criado aqui com 'sudo ip' (NOPASSWD da demo), sem o arquivo de estado do lab/netns.sh (que usa sudo tee/rm).
HOST_IF=veth-placa; ATK_IF=veth-atk; HOST_IP=10.99.0.1
if ! ip netns list 2>/dev/null | grep -qw atk; then
  sudo ip netns add atk
  if ! sudo ip link add "$HOST_IF" type veth peer name "$ATK_IF" 2>/dev/null; then
    sudo ip netns del atk 2>/dev/null
    echo "ERRO: o kernel nao cria veth neste host. Veja lab/RUNBOOK_LAB.md (plano B: MODO=lo)."; exit 1
  fi
  sudo ip link set "$ATK_IF" netns atk
  sudo ip addr add "$HOST_IP/24" dev "$HOST_IF"
  sudo ip link set "$HOST_IF" up
  for ip in 10.99.0.11 10.99.0.12 10.99.0.13; do
    sudo ip netns exec atk ip addr add "$ip/24" dev "$ATK_IF"
  done
  sudo ip netns exec atk ip link set "$ATK_IF" up
  sudo ip netns exec atk ip link set lo up
  sleep 1
  # a porta 22 precisa estar acessivel do namespace; se o UFW bloquear a veth, abre uma regra temporaria
  if ! sudo ip netns exec atk timeout 5 bash -c "exec 3<>/dev/tcp/$HOST_IP/22" 2>/dev/null; then
    sudo ufw allow in on "$HOST_IF" to any port 22 proto tcp comment sysopai-demo >/dev/null 2>&1 || true
    sleep 1
  fi
  if ! sudo ip netns exec atk timeout 5 bash -c "exec 3<>/dev/tcp/$HOST_IP/22" 2>/dev/null; then
    echo "AVISO: porta 22 ainda inacessivel do namespace; os ataques de SSH podem nao gerar eventos."
  fi
fi

echo -e "${GRN}setup ok${R}: coletor=$(systemctl is-active sysopai-collector) "\
"maxretry=$(sudo fail2ban-client get sshd maxretry 2>/dev/null | tr -dc 0-9) "\
"netns=$(ip netns list 2>/dev/null | grep -qw atk && echo atk || echo nenhum)"
