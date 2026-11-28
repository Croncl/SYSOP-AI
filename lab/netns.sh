#!/usr/bin/env bash
# Modo PLACA ÚNICA do laboratório (O3): uma "máquina atacante" dentro da própria placa, num namespace de rede.
#
#   bash lab/netns.sh up        # cria o namespace 'atk' e o par veth (placa 10.99.0.1, atacante .11 .12 .13)
#   bash lab/netns.sh status
#   bash lab/netns.sh down      # desfaz tudo (inclusive a regra temporária do UFW, se foi criada)
#
# Por que funciona: o tráfego do namespace entra na placa pela interface veth-placa, não pelo loopback. O UFW
# filtra e registra ([UFW BLOCK]), o sshd registra "Invalid user ... from 10.99.0.x" e um ban do fail2ban bloqueia
# de verdade aquele IP. 10.99.0.0/24 está fora das redes protegidas e do ignoreip. Limitação para o artigo:
# atacante e alvo dividem a mesma CPU.
# Plano B (kernel sem veth): MODO=lo bash lab/netns.sh up  -> os IPs vão para o 'lo'. Só a força bruta SSH vale
# (sshd e fail2ban veem o IP de origem); varredura pelo loopback NÃO passa pelo log do UFW.
set -euo pipefail
NS=${NS:-atk}
HOST_IF=veth-placa
ATK_IF=veth-atk
HOST_IP=10.99.0.1
IPS=(10.99.0.11 10.99.0.12 10.99.0.13)
MODO=${MODO:-veth}
ESTADO=/run/sysopai-lab-netns          # guarda o que foi criado, para o 'down' desfazer só isso
UFW_REGRA=(in on "$HOST_IF" to any port 22 proto tcp comment sysopai-lab)

tcp22() {  # $@: prefixo para rodar dentro do namespace (vazio no plano B)
  "$@" timeout 5 bash -c "exec 3<>/dev/tcp/$HOST_IP/22" 2>/dev/null; }

up() {
  if [ "$MODO" = lo ]; then
    sudo ip addr add "$HOST_IP/32" dev lo 2>/dev/null || true
    for ip in "${IPS[@]}"; do sudo ip addr add "$ip/32" dev lo 2>/dev/null || true; done
    echo "lo" | sudo tee "$ESTADO" >/dev/null
    echo "plano B pronto: IPs no lo. Use ALVO=$HOST_IP IFACE=lo IPS=\"${IPS[*]}\" SO_EPISODIOS=\"L1 L2 L3 L4 L8\""
    return
  fi
  ip netns list | grep -qw "$NS" && { echo "namespace $NS já existe (bash $0 status)"; exit 1; }
  sudo ip netns add "$NS"
  if ! sudo ip link add "$HOST_IF" type veth peer name "$ATK_IF" 2>/dev/null; then
    sudo ip netns del "$NS"
    echo "ERRO: o kernel não cria veth. Use o plano B: MODO=lo bash $0 up (ver RUNBOOK_LAB, placa única)"; exit 3
  fi
  sudo ip link set "$ATK_IF" netns "$NS"
  sudo ip addr add "$HOST_IP/24" dev "$HOST_IF"
  sudo ip link set "$HOST_IF" up
  for ip in "${IPS[@]}"; do sudo ip netns exec "$NS" ip addr add "$ip/24" dev "$ATK_IF"; done
  sudo ip netns exec "$NS" ip link set "$ATK_IF" up
  sudo ip netns exec "$NS" ip link set lo up
  echo "veth" | sudo tee "$ESTADO" >/dev/null
  sleep 1
  if ! tcp22 sudo ip netns exec "$NS"; then
    echo "porta 22 inacessível de dentro do namespace (UFW): abrindo regra temporária na veth-placa"
    sudo ufw allow "${UFW_REGRA[@]}" >/dev/null && echo "ufw" | sudo tee -a "$ESTADO" >/dev/null
    sleep 1
  fi
  if tcp22 sudo ip netns exec "$NS"; then
    echo "pronto: atacante ${IPS[*]} (namespace $NS) -> placa $HOST_IP:22 acessível"
    echo "rode: NETNS=$NS bash lab/ataque.sh   (ALVO, IFACE e IPS já têm o padrão do modo placa única)"
  else
    echo "ERRO: o sshd ainda não responde em $HOST_IP:22 (sshd escuta só em um IP? ListenAddress no sshd -T)"; exit 4
  fi
}

down() {
  local st; st=$(cat "$ESTADO" 2>/dev/null || true)
  if grep -qx ufw <<<"$st"; then sudo ufw delete allow "${UFW_REGRA[@]}" >/dev/null || true; echo "regra do UFW removida"; fi
  if grep -qx lo <<<"$st"; then
    for ip in "$HOST_IP" "${IPS[@]}"; do sudo ip addr del "$ip/32" dev lo 2>/dev/null || true; done
  fi
  sudo ip netns del "$NS" 2>/dev/null || true      # leva junto a veth-atk e, com ela, a veth-placa
  sudo ip link del "$HOST_IF" 2>/dev/null || true
  sudo rm -f "$ESTADO"
  echo "modo placa única desfeito"
}

status() {
  echo "estado: $(tr '\n' ' ' < "$ESTADO" 2>/dev/null || echo nenhum)"
  ip netns list
  ip -br addr show "$HOST_IF" 2>/dev/null || true
  sudo ip netns exec "$NS" ip -br addr 2>/dev/null || true
  ip -br addr show lo | grep -o '10\.99\.[0-9.]*' || true
}

case "${1:-}" in
  up) up ;; down) down ;; status) status ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
