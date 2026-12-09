#!/usr/bin/env bash
# SYSOP-AI :: preparacao UNICA do notebook + placa para a demonstracao (rodar uma vez, antes do dia).
#   bash preparar.sh
set -uo pipefail
HOST=${HOST:-opad}
REPO=/home/projetos/SYSOP-AI
ok()  { echo -e "\033[92m  ok\033[0m  $*"; }
die() { echo -e "\033[91m  ERRO\033[0m $*"; exit 1; }

echo "== 1/4 conexao SSH sem senha com a placa ($HOST)"
if ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" true 2>/dev/null; then
  ok "a chave ja esta autorizada"
else
  echo "  autorizando a chave deste notebook (digite a senha do usuario opad):"
  ssh-copy-id -i ~/.ssh/id_ed25519.pub "$HOST" || die "ssh-copy-id falhou"
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" true || die "ainda pede senha"
  ok "chave autorizada"
fi

echo "== 2/4 placa no branch demo"
ssh "$HOST" "cd $REPO && git fetch -q && git checkout -q demo && git pull -q && git log -1 --oneline" \
  || die "git na placa falhou (se reclamar de untracked files: ssh $HOST 'mv $REPO/lab/demo /tmp/demo-antiga' e rode de novo)"
ok "branch demo atualizado"

echo "== 3/4 permissoes da demo na placa (pede a senha do sudo uma vez)"
ssh -t "$HOST" "bash $REPO/lab/demo/install.sh" || die "install.sh falhou"

echo "== 4/4 conferencia"
ssh "$HOST" 'curl -s -m3 -o /dev/null -w "  LLM: http %{http_code}\n" http://127.0.0.1:8080/health; echo "  UFW: $(systemctl is-active ufw)"'
echo; ok "pronto. No dia: bash $(dirname "$0")/apresentar.sh"
