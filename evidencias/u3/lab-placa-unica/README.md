# Laboratório na placa, modo placa única (28–29/11/2026)

Rodada de O3 (detecção e bloqueio aprovado) feita na Orange Pi 4 Pro pelo RustDesk, sem segunda máquina na rede local.

**Montagem:**
- **Atacante:** um namespace de rede na própria placa (`lab/netns.sh`), com os IPs 10.99.0.11, .12 e .13. A placa responde em 10.99.0.1, ligada por um par veth.
- **Código:** commit `acdcf80` (branch `u3-avaliacao`).
- **Unidades:** coletor e agente pela unidade systemd corrigida (F5).
- **Journal:** persistente.
- **fail2ban:** jail `sshd` com `maxretry` 1000 e jail-sombra `sshd-sombra` (ação dummy, 5 falhas em 10 min).
- **Restauração:** feita ao final (`maxretry` 5, só o jail `sshd`).

Roteiro: `lab/RUNBOOK_LAB.md`, seção 0.

**Limitações próprias desta rodada:**
- Atacante e alvo dividem a mesma CPU.
- O L9 (senha errada) não rodou. A placa aceita senha (`passwordauthentication yes`), então dá para incluí-lo numa próxima rodada com `SENHA_SSH=1`.

## Arquivos

| Arquivo | O que é |
|---|---|
| `gabarito.csv`, `ataque.log`, `relogio.txt` | episódios L1 a L8 gravados pelo `lab/ataque.sh` (mesma máquina: skew 0) |
| `deteccao.md`, `csv/` | métricas do `eval_deteccao.metricas` sobre o **pacote completo**: replay do journal, banco da placa, fail2ban simulado e real (jail-sombra) |
| `cadeia.md`, `cadeia.json` | linha do tempo de todos os incidentes do banco (inclui a rodada de 26/11) pelo `eval_deteccao.cadeia` |
| `journal_lab.json`, `fail2ban_lab.log` | só as linhas do laboratório (10.99.0.x), com o MAC removido das linhas do UFW |
| `ambiente.txt`, `fail2ban-estado.txt` | sshd, UFW, redes protegidas, `/props` do llama-server e estado dos jails no momento da coleta |
| `PACOTES.sha256` | sha256 dos pacotes brutos `lab-coleta-20261129-0018.tar.gz` e `lab-bancos-20261128-2308.tar.gz`, guardados fora do repositório (`unidade-3/arquivos_placa/`) |

**Privacidade.** O pacote bruto tem o journal completo, com MACs e tráfego de outros aparelhos da rede doméstica, e o `sysop.db` de produção. Nenhum dos dois entra no repositório (o `.gitignore` já exclui `*.db`). O journal filtrado reproduz as mesmas contagens de VP, FN e FP. O tempo até detectar a varredura muda cerca de 1 s, porque o coletor grava em lote e as linhas removidas mudam o momento de cada gravação.

## Resultado

| Detector | Tipo | VP | FN | FP | Tempo até detectar (mediana) |
|---|---|---|---|---|---|
| SYSOP-AI (replay = banco ao vivo) | força bruta SSH | 2 | 2 | 0 | 25 s (replay), 28 s (banco) |
| SYSOP-AI | varredura | 1 | 2 | 0 | 1 s (replay), 5 s (banco) |
| fail2ban real (jail-sombra) | força bruta SSH | 4 | 0 | 0 | 13 s (máx. 362 s no ataque lento) |
| fail2ban real | varredura | 0 | 3 | 0 | — |

O fail2ban simulado deu o mesmo resultado do real em todos os episódios.

**Falsos negativos do SYSOP-AI e seus motivos:**
- **L3** (8 falhas) e **L8** (lento, no máximo 7 em 10 min): abaixo do limiar de 10, previstos no gabarito.
- **L7** (9 portas): abaixo do limiar, previsto.
- **L6** (varredura de 1000 portas): **não previsto**. O UFW tem um limite **global** de log (3/min, rajada 10). O L5 consumiu a rajada 32 s antes, e só 1 porta do L6 foi registrada. É a limitação E52, agora medida na placa.

**Episódio benigno L4** (2 erros de usuário): nenhum detector o marcou.

**Consolidação:** o L1 (30 falhas) virou **um** incidente com n=30. Na rodada de 26/11, ainda com o código antigo, o mesmo tipo de ataque gerou 5 incidentes.

**Cadeia do ban (incidente 11, ação #13):**
1. Detecção em 23 s depois da 1ª falha.
2. Decisão do LLM (Qwen2.5-1,5B, 1 chamada, 54 s): `block_ip` 10.99.0.11, confiança 0,95, aceita pela validação.
3. Aprovação humana (`opad`) 374 s depois da proposta.
4. Execução **pela unidade systemd** e Reflect: "ban confirmado".
5. De dentro do namespace, 10.99.0.11 recebeu "Connection refused" e 10.99.0.12 seguiu em "Permission denied".
6. Unban feito pelo administrador.

Na rodada de 26/11, as ações #3 e #9 falharam sob o systemd (F5) e a #12 só funcionou fora dele.

**Tempo de decisão do LLM na placa:** 46, 54 e 76 s por incidente (1,5B, uma chamada cada).

**Pendente:** o primeiro `systemctl start` depois da aprovação falhou sem deixar rastro no banco; o segundo executou. Diagnóstico em `evidencias/LAB_FALHAS.md` (F9).
