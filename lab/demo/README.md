# Demonstração ao vivo do SYSOP-AI (laboratório O3)

Tela dividida, em tempo real, para apresentar o SYSOP-AI: você dispara ataques de um painel e vê
a placa (Orange Pi 4 Pro) **detectar** e **responder**, tudo real, via SSH/Tailscale a partir do notebook.

```
┌─ PAINEL DE ATAQUE (voce comanda) ──┬─ ALVO: journal ao vivo (sshd/UFW) ─┐
│  [1] Forca bruta SSH   -> detecta  │  sshd: Invalid user ... 10.99.0.11 │
│  [2] Varredura nmap    -> detecta  │  [UFW BLOCK] ...                    │
│  [5] Sondagem servico  -> detecta  ├─ ALVO: deteccao ao vivo ───────────┤
│  [3][4][6] casos benignos          │  INCIDENTE #7 forca bruta SSH      │
│  [9] Cadeia do ban (LLM+aprovacao) │  eventos=12 sev=high               │
│                                     │  ACAO #3 ban_ip conf=0.95 pending  │
└─────────────────────────────────────┴─────────────────────────────────────┘
```

É o mesmo laboratório do artigo (Seção 4.5 / Tabela 5): o "atacante" é um *network namespace*
dentro da própria placa (`lab/netns.sh`), com IP externo falso (10.99.0.11/.12/.13). O tráfego passa
por UFW, sshd e fail2ban de verdade, e um ban bloqueia aquele IP de fato.

## Clonar no notebook (branch `demo`)

Tudo da demonstração está no branch **`demo`** do repositório: `lab/demo/` (roda na placa) e
`lab/painel/` (roda no notebook). O repositório é público, então dá para clonar sem login:

```bash
git clone -b demo https://github.com/Croncl/SYSOP-AI.git
cd SYSOP-AI
# com chave SSH cadastrada no GitHub (para poder dar push):
#   git clone -b demo git@github.com:Croncl/SYSOP-AI.git
```

Já clonou antes? Atualize com `git fetch && git checkout demo && git pull`.

**No notebook não é preciso** venv, `pip install`, modelo `.gguf` nem `.env`: coletor, banco, LLM e
fail2ban rodam na placa. O notebook só precisa de:

1. **Python 3** (só a biblioteca padrão), para o painel visual (`lab/painel/painel.py`).
2. **`ssh` e `tmux`**: `sudo apt install openssh-client tmux`.
3. **A chave SSH da placa**, copiada **por fora do git** (pendrive ou `scp`). A chave **nunca** vai
   para o repositório. Coloque-a em `~/.ssh/`, rode `chmod 600` nela e, se quiser, crie o alias `opad`
   no `~/.ssh/config`:
   ```
   Host opad
       HostName 192.168.0.6        # pela LAN; ou o IP do Tailscale
       User opad
       IdentityFile ~/.ssh/<arquivo-da-chave>
   ```
   Teste antes: `ssh opad true && echo OK`.
4. **Na placa, o mesmo branch.** Os scripts chamam `/home/projetos/SYSOP-AI/lab/demo/` na placa:
   ```bash
   ssh opad 'cd /home/projetos/SYSOP-AI && git fetch && git checkout demo && git pull'
   ```
   Se o checkout reclamar de *untracked files would be overwritten* (cópia antiga de `lab/demo` feita
   pelo `deploy.sh`), mova a cópia antiga para outro lugar (`mv lab/demo /tmp/demo-antiga`) e repita.

Depois, siga **Instalação** (uma vez) e **Rodar** abaixo. O painel no navegador está em
[`../painel/README.md`](../painel/README.md).

## Arquitetura

- **Notebook (Debian 13):** só abre a tela via SSH. Nada de ataque sai pela rede da tailnet
  (o fail2ban ignora a faixa `100.64.0.0/10` do Tailscale, e atacar por lá te trancaria fora da placa).
- **Placa:** roda tudo — coletor, triagem, incidentes, LLM local (nó Plan), fail2ban, e os três painéis
  numa sessão `tmux`.
- A detecção é **código** (regras + SQL). O LLM só entra na resposta ([9]), e o ban só depois de **você**
  aprovar.

## Instalação (uma vez, na placa)

Do notebook:
```bash
ssh opad 'cd /home/projetos/SYSOP-AI && git fetch && git checkout demo && bash lab/demo/install.sh'
```
Pede a senha do sudo uma vez. Instala um drop-in de sudoers **restrito** (só os comandos da demo) para a
apresentação não parar pedindo senha. `opad` já tem sudo; isso não concede poder novo. Desfazer:
`bash lab/demo/install.sh --uninstall`.

Pré-requisitos já presentes na placa: coletor (`sysopai-collector`), LLM no `127.0.0.1:8080`,
`fail2ban`, `nmap`, `tmux`. Para a **varredura** ([2]) detectar, o `ufw` precisa estar ativo
(`sudo systemctl restart ufw`); força bruta e cadeia do ban não dependem disso.

## Rodar a demonstração (no notebook)

```bash
bash lab/demo/run-demo.sh          # ou:  HOST=opad bash lab/demo/run-demo.sh
```

Abre a tela. Sair do tmux: `Ctrl-b d`. Encerrar e restaurar o laboratório (na placa):
```bash
ssh opad 'bash /home/projetos/SYSOP-AI/lab/demo/stop-demo.sh'
```

## Roteiro sugerido (~8 min)

1. **[1] Força bruta SSH** — 12 tentativas. Em ~3 s surge o incidente `brute_force_ssh` (sev high).
2. **[3] Força bruta abaixo do limiar** — 8 tentativas: nada acontece (abaixo de 10). Mostra que a regra é determinística.
3. **[5] Sondagem de serviço** — 6 banner grabs: incidente `service_probe`.
4. **[6] Acesso benigno** — 2 erros de usuário: nenhum alarme (controle negativo).
5. **[2] Varredura** (se o UFW estiver ativo) — `port_scan`.
6. **[9] Cadeia do ban** — o LLM propõe uma ação por incidente (~50 s cada); você aprova **só** o IP
   da força bruta; o fail2ban aplica; o Reflect verifica; a conexão daquele IP passa a ser recusada.
7. **[r]** desfaz os bans da demo ao final (os incidentes ficam como evidência: a auditoria é append-only).

## Arquivos

| Arquivo | Papel |
|---|---|
| `run-demo.sh` | abre a demo a partir do notebook (SSH) |
| `demo.sh` | lançador na placa: preflight + sobe netns + monta o `tmux` de 3 painéis |
| `control.sh` | painel esquerdo: menu de ataques e a cadeia do ban |
| `attack.sh` | dispara um cenário (reusa as primitivas de `lab/ataque.sh`) |
| `watch.py` | painel inferior direito: detecção ao vivo (lê o banco como `sysop`) |
| `install.sh` | instala o sudoers restrito e confere ferramentas (uma vez) |
| `stop-demo.sh` | encerra a tela e restaura o laboratório |
| `sysopai-demo.sudoers` | drop-in de sudoers restrito aos comandos da demo |

## Limites (honestos, para a banca)

- Atacante e alvo dividem a mesma CPU (modo placa única), como no artigo.
- A varredura só é vista na medida em que o UFW registra (limite de 3 linhas/min, rajada de 10):
  varreduras grandes são subestimadas.
- O LLM leva ~50 s por incidente; a detecção (código) é em segundos — a demora está só na resposta.
