# Detecção (O3): SYSOP-AI e fail2ban contra o gabarito

3 episódios: ssh_bruteforce=0, port_scan=1, service_probe=2, benigno=0

## Métricas por detector e tipo

| detector | tipo | episódios | VP | FN | FP | precisão | recall | F1 | tempo até detectar, mediana (s) | máx (s) | duplicatas |
|---|---|---|---|---|---|---|---|---|---|---|---|
| SYSOP-AI (replay do journal) | ssh_bruteforce | 0 | 0 | 0 | 0 | – | – | – | – | – | 0 |
| SYSOP-AI (replay do journal) | port_scan | 1 | 1 | 0 | 0 | 100% (IC 21–100) | 100% (IC 21–100) | 1.00 | 5 | 5 | 0 |
| SYSOP-AI (replay do journal) | service_probe | 2 | 1 | 1 | 0 | 100% (IC 21–100) | 50% (IC 9–91) | 0.67 | 20 | 20 | 0 |
| SYSOP-AI (banco da placa) | ssh_bruteforce | 0 | 0 | 0 | 0 | – | – | – | – | – | 0 |
| SYSOP-AI (banco da placa) | port_scan | 1 | 0 | 1 | 0 | – | 0% (IC 0–79) | – | – | – | 0 |
| SYSOP-AI (banco da placa) | service_probe | 2 | 1 | 1 | 0 | 100% (IC 21–100) | 50% (IC 9–91) | 0.67 | 23 | 23 | 0 |
| fail2ban (simulado) | ssh_bruteforce | 0 | 0 | 0 | 0 | – | – | – | – | – | 0 |
| fail2ban (simulado) | port_scan | 1 | 0 | 1 | 0 | – | 0% (IC 0–79) | – | – | – | 0 |
| fail2ban (simulado) | service_probe | 2 | 0 | 2 | 0 | – | 0% (IC 0–66) | – | – | – | 0 |
| fail2ban (real, sshd-sombra) | ssh_bruteforce | 0 | 0 | 0 | 0 | – | – | – | – | – | 0 |
| fail2ban (real, sshd-sombra) | port_scan | 1 | 0 | 1 | 0 | – | 0% (IC 0–79) | – | – | – | 0 |
| fail2ban (real, sshd-sombra) | service_probe | 2 | 0 | 2 | 0 | – | 0% (IC 0–66) | – | – | – | 0 |

## Episódios

| episódio | tipo | IP | duração (s) | esperado | falhas SSH (máx/10 min) | portas (máx/10 min) | SYSOP-AI (replay do journal) | SYSOP-AI (banco da placa) | fail2ban (simulado) | fail2ban (real, sshd-sombra) |
|---|---|---|---|---|---|---|---|---|---|---|
| L10 | service_probe | 10.99.0.11 | 1 | nao_detectar | 0 (0) | 0 (0) | FN | FN | FN | FN |
| L11 | service_probe | 10.99.0.12 | 31 | detectar | 0 (0) | 0 (0) | detectou | detectou | FN | FN |
| L12 | port_scan | 10.99.0.13 | 6 | detectar | 0 (0) | 10 (10) | detectou | FN | FN | FN |

## Falsos negativos e falsos positivos, com o motivo provável

| detector | tipo | episódio/IP | resultado | motivo provável | esperado no gabarito |
|---|---|---|---|---|---|
| SYSOP-AI (replay do journal) | service_probe | L10 | FN | abaixo do limiar: no máximo 4 sondagens em 10 min (limiar 5); uma sondagem isolada é agravante, não incidente (13.15) | nao_detectar |
| SYSOP-AI (banco da placa) | port_scan | L12 | FN | não explicado pelo journal: investigar | detectar |
| SYSOP-AI (banco da placa) | service_probe | L10 | FN | abaixo do limiar: no máximo 4 sondagens em 10 min (limiar 5); uma sondagem isolada é agravante, não incidente (13.15) | nao_detectar |
| fail2ban (simulado) | port_scan | L12 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (simulado) | service_probe | L10 | FN | a jail sshd não conta conexão fechada antes de autenticar | nao_detectar |
| fail2ban (simulado) | service_probe | L11 | FN | a jail sshd não conta conexão fechada antes de autenticar | detectar |
| fail2ban (real, sshd-sombra) | port_scan | L12 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (real, sshd-sombra) | service_probe | L10 | FN | a jail sshd não conta conexão fechada antes de autenticar | nao_detectar |
| fail2ban (real, sshd-sombra) | service_probe | L11 | FN | a jail sshd não conta conexão fechada antes de autenticar | detectar |


Detecções fora da janela do laboratório, ignoradas: SYSOP-AI (banco da placa): 14

