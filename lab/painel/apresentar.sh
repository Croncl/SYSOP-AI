#!/usr/bin/env bash
# SYSOP-AI :: o que rodar NO DIA. Abre o painel no navegador e da um menu de ataques neste terminal.
#   bash apresentar.sh            (com a placa)
#   bash apresentar.sh --simular  (ensaio sem a placa)
set -uo pipefail
cd "$(dirname "$0")"
export HOST=${HOST:-opad}

if [ "${1:-}" = "--simular" ]; then exec python3 painel.py --simular; fi

echo "== conectando na placa ($HOST)..."
ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" true 2>/dev/null \
  || { echo "  sem conexao SSH. Confira 'tailscale status' e rode: bash preparar.sh"; exit 1; }
echo "  ok"

echo "== reset: comecando limpo (desbane os IPs da demo de ensaios anteriores)"
bash atacar.sh reset

python3 painel.py --host "$HOST" --keep-alive >/tmp/sysopai-painel.log 2>&1 &
PAINEL=$!
trap 'kill $PAINEL 2>/dev/null' EXIT
sleep 2; echo "  painel aberto no navegador (log: /tmp/sysopai-painel.log)"

while true; do
  cat <<M

  ATAQUES (veja o painel reagir)
   1) forca bruta SSH      -> incidente
   2) acesso benigno       -> NAO alarma
   3) sondagem de servico  -> incidente
   4) varredura de portas  -> incidente
   5) escalada de privilegio (conta nova no grupo sudo) -> incidente CRITICO
   r) desfazer bans da demo (no fim)
   s) sair (desfaz os bans e fecha o painel)
  Depois dos ataques: no navegador, "Rodar agente" e depois "Aprovar" a acao da forca bruta.
M
  read -rp "  escolha: " op
  case "$op" in
    1) bash atacar.sh brute ;;  2) bash atacar.sh benign ;;
    3) bash atacar.sh probe ;;  4) bash atacar.sh scan ;;
    5) bash atacar.sh escalada ;;
    r) bash atacar.sh reset ;;  s) bash atacar.sh reset; break ;;
    *) echo "  opcao invalida" ;;
  esac
done
