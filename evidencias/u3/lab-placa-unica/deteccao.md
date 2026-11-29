# Detecção (O3): SYSOP-AI e fail2ban contra o gabarito

8 episódios: ssh_bruteforce=4, port_scan=3, benigno=1

## Métricas por detector e tipo

| detector | tipo | episódios | VP | FN | FP | precisão | recall | F1 | tempo até detectar, mediana (s) | máx (s) | duplicatas |
|---|---|---|---|---|---|---|---|---|---|---|---|
| SYSOP-AI (replay do journal) | ssh_bruteforce | 4 | 2 | 2 | 0 | 100% (IC 34–100) | 50% (IC 15–85) | 0.67 | 25 | 29 | 0 |
| SYSOP-AI (replay do journal) | port_scan | 3 | 1 | 2 | 0 | 100% (IC 21–100) | 33% (IC 6–79) | 0.50 | 1 | 1 | 0 |
| SYSOP-AI (banco da placa) | ssh_bruteforce | 4 | 2 | 2 | 0 | 100% (IC 34–100) | 50% (IC 15–85) | 0.67 | 28 | 33 | 0 |
| SYSOP-AI (banco da placa) | port_scan | 3 | 1 | 2 | 0 | 100% (IC 21–100) | 33% (IC 6–79) | 0.50 | 5 | 5 | 0 |
| fail2ban (simulado) | ssh_bruteforce | 4 | 4 | 0 | 0 | 100% (IC 51–100) | 100% (IC 51–100) | 1.00 | 14 | 362 | 0 |
| fail2ban (simulado) | port_scan | 3 | 0 | 3 | 0 | – | 0% (IC 0–56) | – | – | – | 0 |
| fail2ban (real, sshd-sombra) | ssh_bruteforce | 4 | 4 | 0 | 0 | 100% (IC 51–100) | 100% (IC 51–100) | 1.00 | 13 | 362 | 0 |
| fail2ban (real, sshd-sombra) | port_scan | 3 | 0 | 3 | 0 | – | 0% (IC 0–56) | – | – | – | 0 |

## Episódios

| episódio | tipo | IP | duração (s) | esperado | falhas SSH (máx/10 min) | portas (máx/10 min) | SYSOP-AI (replay do journal) | SYSOP-AI (banco da placa) | fail2ban (simulado) | fail2ban (real, sshd-sombra) |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | ssh_bruteforce | 10.99.0.11 | 70 | detectar | 30 (30) | 0 (0) | detectou | detectou | detectou | detectou |
| L2 | ssh_bruteforce | 10.99.0.12 | 33 | detectar | 10 (10) | 0 (0) | detectou | detectou | detectou | detectou |
| L3 | ssh_bruteforce | 10.99.0.13 | 26 | nao_detectar | 8 (8) | 0 (0) | FN | FN | detectou | detectou |
| L5 | port_scan | 10.99.0.11 | 1 | detectar | 0 (0) | 10 (10) | detectou | detectou | FN | FN |
| L6 | port_scan | 10.99.0.12 | 3 | detectar | 0 (0) | 1 (1) | FN | FN | FN | FN |
| L4 | benigno | 10.99.0.13 | 9 | nao_detectar | 2 (2) | 0 (0) | — | — | — | — |
| L7 | port_scan | 10.99.0.13 | 0 | nao_detectar | 0 (0) | 9 (9) | FN | FN | FN | FN |
| L8 | ssh_bruteforce | 10.99.0.11 | 1084 | nao_detectar | 12 (7) | 0 (0) | FN | FN | detectou | detectou |

## Falsos negativos e falsos positivos, com o motivo provável

| detector | tipo | episódio/IP | resultado | motivo provável | esperado no gabarito |
|---|---|---|---|---|---|
| SYSOP-AI (replay do journal) | ssh_bruteforce | L3 | FN | abaixo do limiar: no máximo 8 falhas em 10 min (limiar 10) | nao_detectar |
| SYSOP-AI (replay do journal) | ssh_bruteforce | L8 | FN | abaixo do limiar: no máximo 7 falhas em 10 min (limiar 10) | nao_detectar |
| SYSOP-AI (replay do journal) | port_scan | L6 | FN | abaixo do limiar: no máximo 1 portas distintas registradas em 10 min (limiar 10; o log do UFW tem limite de 3/min, rajada 10) | detectar |
| SYSOP-AI (replay do journal) | port_scan | L7 | FN | abaixo do limiar: no máximo 9 portas distintas registradas em 10 min (limiar 10; o log do UFW tem limite de 3/min, rajada 10) | nao_detectar |
| SYSOP-AI (banco da placa) | ssh_bruteforce | L3 | FN | abaixo do limiar: no máximo 8 falhas em 10 min (limiar 10) | nao_detectar |
| SYSOP-AI (banco da placa) | ssh_bruteforce | L8 | FN | abaixo do limiar: no máximo 7 falhas em 10 min (limiar 10) | nao_detectar |
| SYSOP-AI (banco da placa) | port_scan | L6 | FN | abaixo do limiar: no máximo 1 portas distintas registradas em 10 min (limiar 10; o log do UFW tem limite de 3/min, rajada 10) | detectar |
| SYSOP-AI (banco da placa) | port_scan | L7 | FN | abaixo do limiar: no máximo 9 portas distintas registradas em 10 min (limiar 10; o log do UFW tem limite de 3/min, rajada 10) | nao_detectar |
| fail2ban (simulado) | port_scan | L5 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (simulado) | port_scan | L6 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (simulado) | port_scan | L7 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | nao_detectar |
| fail2ban (real, sshd-sombra) | port_scan | L5 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (real, sshd-sombra) | port_scan | L6 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | detectar |
| fail2ban (real, sshd-sombra) | port_scan | L7 | FN | a jail sshd não lê o UFW: o fail2ban da placa não tem jail de varredura | nao_detectar |


Detecções fora da janela do laboratório, ignoradas: SYSOP-AI (banco da placa): 10

