#!/usr/bin/env bash
# SYSOP-AI — painel de CONTROLE da demonstração (lado esquerdo). Roda como 'opad'.
# Cada tecla dispara um cenário real contra a placa; a reação aparece no painel da direita.
set -uo pipefail

REPO=${REPO:-/home/projetos/SYSOP-AI}
PY=$REPO/venv/bin/python
CLI="$PY $REPO/sysopai/cli.py"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="\033[1m"; R="\033[0m"; CYN="\033[96m"; GRN="\033[92m"; YEL="\033[93m"; RED="\033[91m"; DIM="\033[2m"

sysop_cli() { sudo -u sysop $CLI "$@"; }   # run-once / leitura pelo serviço (coberto pelo sudoers da demo)

menu() {
  clear
  echo -e "${B}${CYN}  SYSOP-AI — PAINEL DE ATAQUE (demonstracao O3)${R}"
  echo -e "${DIM}  atacante: namespace 'atk' na placa (10.99.0.11/.12/.13) -> alvo 10.99.0.1${R}"
  echo -e "${DIM}  ---------------------------------------------------------------${R}"
  echo -e "  ${B}Ataques que o SYSOP-AI DEVE detectar:${R}"
  echo -e "    ${GRN}[1]${R} Forca bruta SSH   (12 tentativas)      -> brute_force_ssh"
  echo -e "    ${GRN}[2]${R} Varredura de portas (nmap 1-100)       -> port_scan"
  echo -e "    ${GRN}[5]${R} Sondagem de servico (6 banner grabs)   -> service_probe"
  echo
  echo -e "  ${B}Casos que NAO devem alarmar (controle):${R}"
  echo -e "    ${YEL}[3]${R} Forca bruta abaixo do limiar (8)       -> nada"
  echo -e "    ${YEL}[4]${R} Varredura pequena (9 portas)           -> nada"
  echo -e "    ${YEL}[6]${R} Acesso benigno (2 erros de usuario)    -> nada"
  echo
  echo -e "  ${B}Resposta a incidente:${R}"
  echo -e "    ${RED}[9]${R} Cadeia do ban: LLM propoe -> aprovacao humana -> fail2ban -> verifica"
  echo
  echo -e "    ${DIM}[r] desfazer bans da demo   [s] status   [q] sair${R}"
  echo
  echo -ne "  ${B}escolha> ${R}"
}

fire() { echo; bash "$HERE/attack.sh" "$1"; echo; read -rp "  [enter para voltar ao menu] " _; }

ban_chain() {
  clear
  echo -e "${B}${RED}  CADEIA DE RESPOSTA A INCIDENTE${R}"
  echo -e "${DIM}  O codigo ja detectou. Agora o LLM local (no Plan) propoe UMA acao por incidente.${R}"
  echo -e "${DIM}  Cada incidente custa ~50 s de inferencia na placa. Aguarde...${R}\n"
  sysop_cli run-once --max 5
  echo -e "\n${B}  Acoes propostas (pendentes de aprovacao humana):${R}"
  $CLI pending
  echo
  read -rp "  ID da acao a APROVAR (so IPs 10.99.0.1x; vazio = cancelar): " AID
  if [ -z "${AID:-}" ]; then echo "  cancelado."; read -rp "  [enter] " _; return; fi
  echo -e "\n${B}  Aprovacao (voce e o administrador humano):${R}"
  $CLI approve "$AID" || { echo "  nao aprovado."; read -rp "  [enter] " _; return; }
  echo -e "\n${B}  Executando o que foi aprovado e verificando (Reflect)...${R}"
  sysop_cli run-once --max 5
  echo -e "\n${B}  IPs banidos no fail2ban agora:${R}"
  sudo fail2ban-client get sshd banip 2>/dev/null || echo "  (fail2ban nao respondeu)"
  echo -e "\n${DIM}  Confira no painel da direita: a acao deve estar 'verified'. O IP banido tem a conexao recusada.${R}"
  read -rp "  [enter para voltar ao menu] " _
}

reset_bans() {
  echo
  for ip in 10.99.0.11 10.99.0.12 10.99.0.13; do
    sudo fail2ban-client set sshd unbanip "$ip" >/dev/null 2>&1 && echo "  desbanido $ip" || true
  done
  echo -e "${DIM}  (incidentes e trilha de auditoria sao append-only e ficam como evidencia.)${R}"
  read -rp "  [enter] " _
}

status() {
  echo
  echo -ne "  coletor: "; systemctl is-active sysopai-collector
  echo -ne "  ufw: ";     systemctl is-active ufw 2>&1
  echo -ne "  llm: ";     curl -s -m3 -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8080/health 2>/dev/null || echo "sem resposta"
  echo -ne "  netns atk: "; ip netns list 2>/dev/null | grep -qw atk && echo "ativo" || echo "AUSENTE"
  read -rp "  [enter] " _
}

while true; do
  menu
  read -rsn1 key || exit 0
  case "$key" in
    1) fire brute ;;
    2) fire scan ;;
    3) fire brute-under ;;
    4) fire scan-under ;;
    5) fire probe ;;
    6) fire benign ;;
    9) ban_chain ;;
    r|R) reset_bans ;;
    s|S) status ;;
    q|Q) clear; echo "encerrado."; exit 0 ;;
  esac
done
