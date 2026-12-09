#!/usr/bin/env bash
# SYSOP-AI — disparo VISUAL de UM cenário de ataque da demonstração (O3), dentro do namespace 'atk'.
# Mostra cada passo do ataque saindo em tempo real (nada de saida escondida).
set -uo pipefail

NS=${NS:-atk}; ALVO=${ALVO:-10.99.0.1}; IFACE=${IFACE:-veth-atk}
A=10.99.0.11; B=10.99.0.12; C=10.99.0.13
SPEED=${SPEED:-1}; PROBE_GAP=${PROBE_GAP:-3}

B_=$'\033[1m'; R=$'\033[0m'; RED=$'\033[91m'; GRN=$'\033[92m'; YEL=$'\033[93m'; CYN=$'\033[96m'; MAG=$'\033[95m'; DIM=$'\033[2m'
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
inns() { sudo ip netns exec "$NS" "$@"; }
banner() { echo; echo "${B_}${1}${2}${R}"; echo "${DIM}  origem ${3} -> alvo ${ALVO}:22${R}"; echo; }

# Nomes que robos de forca bruta realmente testam em placas ARM. Precisam NAO existir na placa: so usuario
# inexistente gera "Invalid user" (conta na regra); um usuario que existe, sem senha (BatchMode), nao gera falha.
# Por isso 'root' fica de fora, e qualquer nome que exista na placa e pulado na hora (id).
NOMES_BRUTE=(admin orangepi orange sbcadmin ubuntu pi user test oracle support guest ftpuser postgres deploy
             debian armbian odroid rock radxa)
NOMES_OK=(opda oapd)   # acesso benigno: alguem errando o proprio usuario (opad)

ssh_invalid() {   # $1=ip  $2=n  $3=nome do array de nomes
  local ip=$1 n=$2 i=0 u; local -n lista=$3; local nomes=()
  for u in "${lista[@]}"; do id "$u" >/dev/null 2>&1 || nomes+=("$u"); done
  [ "${#nomes[@]}" -ge "$n" ] || { echo "${RED}ERRO: so ${#nomes[@]} nomes inexistentes na placa (precisa de $n).${R}"; return 1; }
  for u in "${nomes[@]:0:$n}"; do
    i=$((i+1))
    printf "  ${DIM}[%02d/%02d]${R} ${ip} -> ssh ${CYN}%s${R}@${ALVO} ... " "$i" "$n" "$u"
    if inns ssh -b "$ip" "${SSH_OPTS[@]}" "${u}@${ALVO}" true >/dev/null 2>&1; then
      printf "${GRN}conectou?!${R}\n"
    else
      printf "${RED}recusado${R} ${DIM}(invalid user -> vira 1 evento no alvo)${R}\n"
    fi
    sleep "$SPEED"
  done
}

port_scan() {     # $1=ip  $2...=portas
  local ip=$1; shift
  # O UFW no nivel "low" limita o log (rajada de 10, depois 3/min): uma varredura de 100 portas
  # registraria so ~10 e a deteccao (limiar 10) ficaria no fio. "full" nao limita, mas loga TODO
  # pacote: mantido so durante a varredura, senao o volume tranca o banco do coletor (busy_timeout 5 s).
  local lvl
  lvl=$(sudo ufw status verbose 2>/dev/null | sed -n 's/^Logging: on (\(.*\))/\1/p')
  [ -n "$lvl" ] && sudo ufw logging full >/dev/null 2>&1
  restore_log() { [ -n "$lvl" ] && sudo ufw logging "$lvl" >/dev/null 2>&1; }
  trap restore_log EXIT INT TERM
  echo "  ${DIM}nmap -sS (SYN) de ${ip}, portas ${*}...${R}"
  inns nmap -sS -Pn -n -e "$IFACE" -S "$ip" --max-retries 0 "$@" "$ALVO" 2>&1 \
    | grep -E "Nmap scan|PORT|open|closed|filtered|scanned" | sed "s/^/    /"
  sleep 2                      # deixa o journal escoar antes de voltar o nivel
  restore_log; trap - EXIT INT TERM
  echo "  ${DIM}cada porta fechada vira um [UFW BLOCK] no log do alvo${R}"
}

service_probe() { # $1=ip  $2=n
  local ip=$1 n=$2 i
  for i in $(seq "$n"); do
    printf "  ${DIM}[%d/%d]${R} ${ip} -> conecta na 22, le o banner e fecha antes da troca de chaves ... " "$i" "$n"
    inns python3 -c 'import socket,sys
s=socket.socket(); s.settimeout(5); s.bind((sys.argv[1],0)); s.connect((sys.argv[2],22)); b=s.recv(64); s.close()
print(b.decode(errors="replace").strip()[:40])' "$ip" "$ALVO" 2>/dev/null \
      && true || echo "${DIM}(sem banner)${R}"
    sleep "$PROBE_GAP"
  done
  echo "  ${DIM}sondagem repetida -> incidente service_probe${R}"
}

escalada() {      # conta nova + grupo privilegiado: o que um invasor faz DEPOIS de entrar (persistência)
  local u=demo-intruso
  id "$u" >/dev/null 2>&1 && sudo -n /usr/sbin/userdel "$u" 2>/dev/null
  echo "  ${DIM}[1/3]${R} useradd ${CYN}${u}${R} (sem senha, shell nologin) ... "
  sudo -n /usr/sbin/useradd -M -s /usr/sbin/nologin "$u" && echo "        ${RED}conta criada${R} ${DIM}(journal: new user)${R}"
  sleep 2
  echo "  ${DIM}[2/3]${R} usermod -aG ${CYN}sudo${R} ${u} ... "
  sudo -n /usr/sbin/usermod -aG sudo "$u" && echo "        ${RED}conta no grupo sudo${R} ${DIM}(journal: add to group 'sudo')${R}"
  sleep 3
  echo "  ${DIM}[3/3]${R} desfazendo: userdel ${u} ... "
  sudo -n /usr/sbin/userdel "$u" && echo "        ${GRN}conta removida${R}"
  echo "  ${DIM}conta nova -> incidente high; entrada no grupo sudo -> incidente CRITICAL${R}"
}

[ "${1:-}" = escalada ] && { banner "${MAG}>> ESCALADA DE PRIVILEGIO" " — conta nova no grupo sudo (DEVE detectar)" "sessao local"; escalada; echo; echo "  ${B_}${GRN}>> ataque concluido.${R}"; exit 0; }

ip netns list 2>/dev/null | grep -qw "$NS" || { echo "${RED}ERRO: namespace '$NS' nao existe. Rode o setup/t1-ataque.sh.${R}"; exit 1; }

case "${1:-}" in
  brute)        banner "${RED}>> FORCA BRUTA SSH" " — 12 usuarios comuns (admin, orangepi, ...) (DEVE detectar)" "$A"; ssh_invalid "$A" 12 NOMES_BRUTE ;;
  brute-under)  banner "${YEL}>> FORCA BRUTA ABAIXO DO LIMIAR" " — 8 tentativas (NAO deve detectar)" "$B"; ssh_invalid "$B" 8 NOMES_BRUTE ;;
  scan)         banner "${RED}>> VARREDURA DE PORTAS" " — nmap 1-100 (DEVE detectar)" "$A"; port_scan "$A" -p 1-100 ;;
  scan-under)   banner "${YEL}>> VARREDURA PEQUENA" " — 9 portas (NAO deve detectar)" "$B"; port_scan "$B" -p 2000-2008 ;;
  probe)        banner "${RED}>> SONDAGEM DE SERVICO" " — 6 banner grabs (DEVE detectar)" "$C"; service_probe "$C" 6 ;;
  benign)       banner "${GRN}>> ACESSO BENIGNO" " — 2 erros de usuario (NAO deve detectar)" "$C"; ssh_invalid "$C" 2 NOMES_OK ;;
  *) echo "uso: bash attack.sh {brute|scan|probe|escalada|brute-under|scan-under|benign}"; exit 2 ;;
esac
echo; echo "  ${B_}${GRN}>> ataque concluido.${R} Veja o alvo (Terminal 2): o evento entra e, se cruzar o limiar, surge o INCIDENTE."
