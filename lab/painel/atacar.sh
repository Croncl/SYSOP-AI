#!/usr/bin/env bash
# SYSOP-AI :: dispara UM ataque do laboratorio a partir do notebook (terminal separado do painel).
# O ataque sai do namespace 'atk' DENTRO da placa (IPs 10.99.0.11/.12/.13): trafego real por UFW e sshd.
#
#   ./atacar.sh brute     forca bruta SSH, 12 usuarios inexistentes   -> DEVE detectar
#   ./atacar.sh scan      varredura nmap das portas 1-100             -> DEVE detectar
#   ./atacar.sh probe     sondagem de versao, 6 banner grabs          -> DEVE detectar
#   ./atacar.sh escalada  conta nova no grupo sudo (desfeita em seguida) -> DEVE detectar
#   ./atacar.sh brute-under | scan-under | benign                     -> NAO deve alarmar (controle)
#   ./atacar.sh todos     brute, scan e probe em sequencia
#   ./atacar.sh reset     desbane os IPs da demo
#
# Destino: HOST=opad@192.168.0.6 ./atacar.sh brute  (sem HOST: testa alias opad, LAN e Tailscale)
# Velocidade: SPEED=2 ./atacar.sh brute                  (segundos entre tentativas)
set -uo pipefail
# Destino: usa $HOST; senao tenta o alias "opad", a LAN e o Tailscale, nessa ordem.
pick() {
  for h in "$@"; do
    if ssh -o BatchMode=yes -o ConnectTimeout=5 "$h" true 2>/dev/null; then echo "$h"; return; fi
  done
  echo "$1"
}
HOST=${HOST:-$(pick opad opad@192.168.0.6 opad@100.111.186.82)}
echo "  destino: $HOST"
REPO=${REPO:-/home/projetos/SYSOP-AI}
D="$REPO/lab/demo"
CEN=${1:-}

prep="sudo -n ip netns list 2>/dev/null | grep -qw atk || bash $D/setup.sh"
run() { ssh -t -o ConnectTimeout=8 "$HOST" "$prep && SPEED=${SPEED:-1} PROBE_GAP=${PROBE_GAP:-3} bash $D/attack.sh $1"; }

case "$CEN" in
  brute|scan|probe|brute-under|scan-under|benign) run "$CEN" ;;
  escalada) ssh -t -o ConnectTimeout=8 "$HOST" "bash $D/attack.sh escalada" ;;
  todos) run brute && run scan && run probe ;;
  reset) ssh -t "$HOST" 'for ip in 10.99.0.11 10.99.0.12 10.99.0.13; do sudo -n fail2ban-client set sshd unbanip $ip 2>/dev/null; done; echo "IPs da demo desbanidos."; id demo-intruso >/dev/null 2>&1 \&\& sudo -n /usr/sbin/userdel demo-intruso \&\& echo "conta demo-intruso removida."' ;;
  *) sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
