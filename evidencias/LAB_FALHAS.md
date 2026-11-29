# Falhas do laboratório (O3), rodada de 26/11/2026

Rodada feita pelo dono da placa com uma segunda máquina na LAN. As falhas e as ações são o registro original dele; a coluna "Correção" foi acrescentada em 28/11/2026 (branch `u3-avaliacao`).

| # | Falha | Efeito | Ação | Correção |
|---|---|---|---|---|
| F1 | `backend = systemd` do jail-sombra falhou (faltava python3-systemd); o reload derrubou todos os jails por ~1 min | Placa sem fail2ban por instantes; corrigido com `apt install python3-systemd` | Registrar no RUNBOOK_LAB (pré-requisito) | `fail2ban-lab.local` usa o backend e o logpath do jail `sshd` (`%(sshd_backend)s`, `%(sshd_log)s`); o roteiro confere com `fail2ban-client -d` antes do reload (commits b8e9826, f3df3f4) |
| F2 | Coletor iniciado antes do checkout u3-avaliacao: rodou com triage.py sem consolidação SSH | Incidentes fragmentados no banco ao vivo (.7 em 5 incidentes) | Análise limpa vem do replay do journal | Roteiro reinstala as unidades e reinicia o coletor depois do checkout da `main` (RUNBOOK_LAB 0.4, f3df3f4) |
| F3 | `sudo nmap` esperou senha: início de L5 e L7 gravado antes do nmap | Tempo até detectar inflado; início corrigido pelo cabeçalho do nmap | Rodar `sudo -v` antes do ataque.sh | `ataque.sh` faz `sudo -v` no começo e renova a credencial a cada 50 s (c7ac44c) |
| F4 | L4 sem login por chave | Episódio benigno sem `Accepted` | Nota do gabarito não vale | Sem chave, o L4 fica só com os 2 erros de usuário e a nota do gabarito diz isso (c7ac44c) |
| F5 | Ban sob a unidade systemd falhou (`no new privileges`), ações #3 e #9; drop-in `NoNewPrivileges=no` não resolveu | Execução só funcionou fora do systemd (#12, verificada) | Corrigir deploy/systemd/sysopai-agent.service | Causa: `ProtectKernelTunables`, `ProtectKernelModules`, `RestrictRealtime` e `LockPersonality` ligam NoNewPrivileges implicitamente para usuário comum. Saíram da unidade; teste trava o retorno (069b245); roteiro confere com `systemd-run` (RUNBOOK_LAB 0.4) |
| F6 | Placa reiniciou durante a rodada: journal anterior perdido; coletor sem eventos após 20:37 | L7, L8, L9 não avaliáveis; L6 parcial (7 portas) | Repetir L7 a L9 e coletar logo após | Journal persistente obrigatório (RUNBOOK_LAB 0.3); coleta imediata após o laboratório (0.9). Causa do reboot ainda não identificada (o diagnóstico 0.1 olha `last -x` e temperatura) |
| F7 | `journal: 0 linhas` no coleta.sh | Sem replay nem fail2ban simulado desta rodada | Journal persistente e coletar antes de qualquer reboot | `coleta.sh` avisa se o journal é volátil e para com erro se vier vazio; `SO_BANCOS=1` salva os bancos (cadeia do ban #12) (f11a1d3) |

**O que se aproveita da rodada de 26/11:** só a cadeia de aprovação no banco: o ban #12 foi aprovado, executado e verificado fora do systemd. As métricas de detecção (O3) serão refeitas na rodada seguinte. Como não há segunda máquina disponível na LAN, essa rodada usa o modo placa única (namespace de rede, RUNBOOK_LAB seção 0).

## Rodada de 28–29/11/2026 (modo placa única, RustDesk)

| # | Falha ou achado | Efeito | Ação |
|---|---|---|---|
| F8 | A restauração de 26/11 não foi feita: `zz-sysopai-lab.local` continuava instalado, com o jail `sshd` em `maxretry` 1000 | De 26/11 a 28/11 a placa ficou sem ban automático por força bruta | Restaurado ao fim desta rodada (`maxretry` 5, só o jail `sshd`); o RUNBOOK_LAB 0.9 confere o `maxretry` |
| F9 | O 1º `systemctl start sysopai-agent` depois da aprovação falhou ("control process exited with error code") sem deixar rastro no banco; o 2º executou e verificou o ban | 27 s entre aprovação e execução; nenhum efeito no resultado | **Diagnosticado e corrigido:** o journal da unidade mostra `sqlite3.OperationalError: database is locked` no UPDATE da execução. O coletor segurava a transação de escrita aberta, esperando a próxima linha do journal (a do `sudo ... approve`) para confirmar o lote. A leitura do journal passou para uma thread, e o lote é confirmado em até 2 s; teste de regressão (d06c29d) |
| A1 | O L6 (1000 portas) não foi registrado: o L5 gastou a rajada global de log do UFW 32 s antes | FN não previsto da varredura (limitação E52, agora medida) | Entra nas limitações do artigo; numa repetição, espaçar L5 e L6 em mais de 4 min |
| A2 | O sshd da placa aceita senha (`passwordauthentication yes`), e o L9 não rodou | Sem episódio de "Failed password" nesta rodada | Numa repetição, usar `SENHA_SSH=1` |
