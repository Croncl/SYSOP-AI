#!/usr/bin/env bash
# SYSOP-AI — instala o necessario para a demonstracao (roda NA PLACA, uma vez).
# Pede a senha do sudo UMA vez. Instala o drop-in do sudoers (dispensa senha nos comandos da demo)
# e confere as ferramentas. Desfazer:  bash install.sh --uninstall
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DROPIN=/etc/sudoers.d/sysopai-demo
SRC="$HERE/sysopai-demo.sudoers"

if [ "${1:-}" = "--uninstall" ]; then
  sudo rm -f "$DROPIN" && echo "removido $DROPIN"
  exit 0
fi

echo "== instalando a demonstracao do SYSOP-AI =="

# 1) ferramentas
for t in tmux nmap; do
  command -v "$t" >/dev/null || { echo "  instalando $t..."; sudo apt-get install -y "$t"; }
done

# 2) permissoes de execucao
chmod +x "$HERE"/*.sh 2>/dev/null || true

# 3) sudoers (validado com visudo ANTES de instalar; nunca instala um arquivo invalido)
tmp="$(mktemp)"; cp "$SRC" "$tmp"
if sudo visudo -cf "$tmp" >/dev/null 2>&1; then
  sudo install -m 0440 -o root -g root "$tmp" "$DROPIN"
  echo "  sudoers: instalado em $DROPIN (validado)"
else
  echo "  ERRO: $SRC nao passou no visudo; nada foi instalado."; rm -f "$tmp"; exit 1
fi
rm -f "$tmp"

# 4) conferencias rapidas
echo "  conferindo acesso sem senha..."
sudo -n -u sysop /home/projetos/SYSOP-AI/venv/bin/python -c 'print("    leitura como sysop: ok")' 2>&1 || echo "    (ainda pede senha? reabra a sessao SSH)"
sudo -n ip netns list >/dev/null 2>&1 && echo "    ip/netns sem senha: ok" || echo "    (ip ainda pede senha? reabra a sessao SSH)"

echo "== pronto. No notebook:  bash lab/demo/run-demo.sh =="
