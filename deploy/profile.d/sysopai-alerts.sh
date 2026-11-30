# SYSOP-AI: alertas das últimas 24 h ao entrar (seção 14.4). Instalar como root:
#   install -m 0644 deploy/profile.d/sysopai-alerts.sh /etc/profile.d/sysopai-alerts.sh
# Lê o journal (SYSLOG_IDENTIFIER sysopai-alert); precisa do grupo systemd-journal. Só em shell interativo.
case $- in *i*) ;; *) return 0 2>/dev/null || exit 0 ;; esac
command -v journalctl >/dev/null 2>&1 || return 0 2>/dev/null
_n=$(journalctl -q -t sysopai-alert --since -24h -o cat 2>/dev/null | wc -l)
if [ "${_n:-0}" -gt 0 ]; then
  printf '\n\033[1;33mSYSOP-AI: %s alerta(s) nas últimas 24 h\033[0m (journalctl -t sysopai-alert --since -24h)\n' "$_n"
  journalctl -q -t sysopai-alert --since -24h -o short 2>/dev/null | tail -n 5 | tr -d '\033'
  echo
fi
unset _n
