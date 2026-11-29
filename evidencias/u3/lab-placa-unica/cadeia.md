# Cadeia detecção → decisão → aprovação → bloqueio

13 incidentes; 11 com decisão do LLM; 15 bans propostos, 5 aprovados por humano, 3 executados e confirmados no fail2ban.

| inc. | tipo | IP | eventos | aberto (UTC) | 1º evento→aberto (s) | decisão | proposta do modelo | aceita | conf. | chamadas LLM | LLM (s) | ação | status | aberto→proposta (s) | proposta→aprovação humana (s) | aprovação→execução (s) | verificado |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | ssh_bruteforce | 203.0.113.77 | 30 | 03:32:35 | – | – | – | – | – | 0 | 0 | #1 ban_ip_fail2ban 203.0.113.77 | verified | 0 | 71 | 494 | sim |
| 2 | ssh_bruteforce | 203.0.113.78 | 30 | 04:55:02 | – | – | – | – | – | 0 | 0 | #2 ban_ip_fail2ban 203.0.113.78 | pending | 0 | – | – | – |
| 3 | ssh_bruteforce | 192.168.0.6 | 11 | 23:00:03 | 26 | block_ip | block_ip | sim | 0.95 | 1 | 10.9 | #3 ban_ip_fail2ban 192.168.0.6 | failed | 7245 | 29402 | 174 | NÃO |
| 3 | ssh_bruteforce | 192.168.0.6 | 11 | 23:00:03 | 26 | block_ip | block_ip | sim | 0.95 | 1 | 10.9 | #9 ban_ip_fail2ban 192.168.0.6 | failed | 37289 | 135 | 4 | NÃO |
| 3 | ssh_bruteforce | 192.168.0.6 | 11 | 23:00:03 | 26 | block_ip | block_ip | sim | 0.95 | 1 | 10.9 | #12 ban_ip_fail2ban 192.168.0.6 | verified | 37928 | 90 | 113 | sim |
| 4 | ssh_bruteforce | 192.168.0.6 | 10 | 23:00:34 | 29 | block_ip | block_ip | sim | 0.95 | 1 | 36.5 | #4 ban_ip_fail2ban 192.168.0.6 | pending | 7251 | – | – | – |
| 5 | ssh_bruteforce | 192.168.0.7 | 10 | 23:01:34 | 36 | block_ip | block_ip | sim | 0.95 | 1 | 39.6 | #5 ban_ip_fail2ban 192.168.0.7 | pending | 7231 | – | – | – |
| 6 | port_scan | 192.168.0.6 | 10 | 23:30:33 | 3 | block_ip | block_ip | sim | 0.95 | 1 | 62.5 | #6 ban_ip_fail2ban 192.168.0.6 | pending | 34913 | – | – | – |
| 7 | ssh_bruteforce | 192.168.0.7 | 10 | 00:16:18 | 29 | block_ip | block_ip | sim | 0.95 | 1 | 37.9 | #7 ban_ip_fail2ban 192.168.0.7 | pending | 32206 | – | – | – |
| 8 | ssh_bruteforce | 192.168.0.7 | 10 | 00:16:44 | 23 | block_ip | block_ip | sim | 0.95 | 1 | 40.4 | #8 ban_ip_fail2ban 192.168.0.7 | pending | 32220 | – | – | – |
| 9 | ssh_bruteforce | 192.168.0.7 | 10 | 00:17:11 | 25 | block_ip | block_ip | sim | 0.95 | 1 | 34.8 | #10 ban_ip_fail2ban 192.168.0.7 | pending | 32696 | – | – | – |
| 10 | ssh_bruteforce | 192.168.0.7 | 10 | 00:17:41 | 28 | block_ip | block_ip | sim | 0.95 | 1 | 39.2 | #11 ban_ip_fail2ban 192.168.0.7 | pending | 32705 | – | – | – |
| 11 | ssh_bruteforce | 10.99.0.11 | 30 | 02:23:25 | 23 | block_ip | block_ip | sim | 0.95 | 1 | 54.0 | #13 ban_ip_fail2ban 10.99.0.11 | verified | 2841 | 374 | 27 | sim |
| 12 | ssh_bruteforce | 10.99.0.12 | 10 | 02:24:45 | 34 | block_ip | block_ip | sim | 0.95 | 1 | 45.8 | #14 ban_ip_fail2ban 10.99.0.12 | pending | 2807 | – | – | – |
| 13 | port_scan | 10.99.0.11 | 10 | 02:35:16 | 5 | block_ip | block_ip | sim | 0.95 | 1 | 75.5 | #15 ban_ip_fail2ban 10.99.0.11 | pending | 2251 | – | – | – |
