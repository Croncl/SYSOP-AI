# Painel visual do SYSOP-AI

Página no navegador que mostra, ao vivo e com explicações, o que chega na placa e como o SYSOP-AI reage:

- **Pipeline** (7 etapas): cada etapa acende quando acontece. O selo de cada uma diz quem age: código, IA ou humano.
- **AGORA**: uma frase explicando o último acontecimento importante.
- **Requisições recebidas**: linhas reais do journal (SSH e firewall). Clique numa linha para ver o texto original e a explicação completa.
- **Contagem × limiar**: o que o código está contando por IP na janela de 10 min, com a marca do limiar de cada regra.
- **Incidentes e respostas**: o incidente aberto pelo código e a ação proposta pelo LLM (proposta → aprovação humana → executada → verificada).
- **Trilha de auditoria**: recolhida por padrão, numa faixa fina no rodapé. Clique para abrir. A faixa mostra o total de eventos e um resumo do último; as linhas importantes vêm destacadas (amarelo para incidente aberto e ação proposta ou executada, vermelho para recusa de execução sem aprovação), e ela abre sozinha quando acontece algo desse tipo.

A leitura é **somente leitura**. Os comandos só rodam quando você clica num destes dois botões:

- **▶ Rodar agente (LLM)**: roda `cli.py run-once --max 5` como `sysop`. O LLM analisa os incidentes abertos e propõe uma ação para cada um (~50 s por incidente).
- **✔ Aprovar ação #N**, nas ações pendentes: roda `cli.py approve N --yes` como `opad` (o administrador humano; o `approve` recusa o usuário do serviço) e, em seguida, `run-once` para executar e verificar. Antes, uma confirmação mostra o IP, com alerta se ele não for do laboratório (10.99.0.x).

O clique é a aprovação humana. A gravação continua sendo feita pela CLI no `approvals.db` separado, e o agente segue sem conseguir se autoaprovar. Os botões só aceitam pedidos vindos da própria página (token aleatório a cada execução); outro site aberto no navegador não consegue acioná-los.

## Como funciona

```
navegador  <--http://127.0.0.1:8787-->  painel.py (notebook)  <--ssh-->  placa: remote_agent.py (como sysop, read-only)
                                                                           ├─ journalctl -f (sshd, kernel/UFW)
                                                                           └─ sysop.db em modo somente leitura
```

O `painel.py` envia o `remote_agent.py` pela própria conexão SSH. **Nada é instalado na placa.** Ele usa a regra de sudoers que o `install.sh` já cria (`opad -> sysop: venv/bin/python`).

## Levar para o notebook

São só 3 arquivos, e o único requisito é Python 3.8+ (apenas a biblioteca padrão):

```
painel/
  painel.py         servidor local + ponte SSH
  painel.html       a interface
  remote_agent.py   leitor enviado à placa
```

O jeito mais simples é clonar o branch `demo`: `git clone -b demo https://github.com/Croncl/SYSOP-AI.git` e entrar em `SYSOP-AI/lab/painel/` (passo a passo em [`../demo/README.md`](../demo/README.md)). Também dá para copiar só a pasta `painel/` por pendrive ou `scp`.

No notebook é preciso:
1. **Python 3** (`python3 --version`; no Windows, `py --version`).
2. **Conseguir fazer `ssh` na placa sem senha** (chave SSH), pela LAN ou pelo Tailscale:
   `ssh opad@192.168.0.6 true && echo OK`
3. Na placa, o `install.sh` já ter sido rodado uma vez (TUTORIAL, item 4).

## Rodar

```bash
cd painel
python3 painel.py                                # acha o destino sozinho
python3 painel.py --host opad@192.168.0.6        # pela rede local (sem Tailscale)
python3 painel.py --host opad@100.111.186.82     # pelo Tailscale
```

Sem `--host`, o painel testa três destinos em ordem e usa o primeiro que responder: o alias `opad` do `~/.ssh/config`, depois a LAN (`192.168.0.6`) e por fim o Tailscale (`100.111.186.82`). O `atacar.sh` faz o mesmo. Assim o mesmo comando funciona num aparelho com Tailscale e num que só esteja na rede local.

O navegador abre sozinho em http://127.0.0.1:8787.

**Num aparelho sem Tailscale:** ele precisa estar na **mesma rede Wi-Fi/cabo** da placa e ter a chave SSH. Vale conferir antes: `ssh opad@192.168.0.6 true && echo OK`. O IP da LAN vem do DHCP e pode mudar; se mudar, passe o novo em `--host`, ou reserve o IP da placa no roteador para não correr esse risco no dia.

**Windows:** funciona igual, com `py painel.py --host opad@100.111.186.82`. O Windows 10/11 já traz o cliente `ssh`. A chave deve estar em `C:\Users\<você>\.ssh\`.

**Ensaio sem a placa:** `python3 painel.py --simular` roda um ciclo de mentira (força bruta → varredura → sondagem de versão → proposta do LLM, que espera você clicar em Aprovar), com uma faixa amarela de SIMULAÇÃO no topo.

Outras opções: `--port 9000`, `--no-browser`, `--keep-alive`, `--grace N`.

**O painel se encerra sozinho** cerca de 30 s depois que você fecha a aba do navegador, para não ficar um processo esquecido ocupando a porta. Recarregar a página (F5) não conta: cabe na carência. Para mantê-lo aberto sem aba, use `--keep-alive`; para mudar a espera, `--grace 60`. Se a porta 8787 estiver ocupada, ele usa a próxima livre e avisa qual.

## Na apresentação

O **ataque** sai de um terminal; o **painel** mostra só a defesa.

```bash
# janela 1: painel (defesa)
python3 painel.py
# janela 2: ataque (comando pronto)
./atacar.sh brute      # forca bruta SSH    -> incidente
./atacar.sh scan       # varredura de portas -> incidente
./atacar.sh probe      # sondagem de versao  -> incidente
./atacar.sh benign     # controle: NAO deve alarmar
./atacar.sh reset      # desbane os IPs da demo no fim
```

O `atacar.sh` prepara o laboratório na primeira vez (namespace `atk`) e roda o `attack.sh` da placa. Para fixar o destino, use `HOST=opad@192.168.0.6 ./atacar.sh brute`. No Windows, rode o mesmo comando pelo Git Bash ou WSL, ou direto: `ssh -t opad@192.168.0.6 "bash /home/projetos/SYSOP-AI/lab/demo/attack.sh brute"`.

Roteiro: ataque → o painel mostra a requisição, a regra disparando e o incidente → **▶ Rodar agente** → o LLM propõe → **✔ Aprovar** → verificado.

## Problemas

| Sintoma | Causa / solução |
|---|---|
| "SSH desconectado: Permission denied (publickey)" | o notebook não tem a chave aceita pela placa |
| "Could not resolve hostname" ou "No route to host" | sem Tailscale no aparelho: use `--host opad@192.168.0.6` e confira se ele está na mesma rede da placa |
| "... a password is required ..." | falta o sudoers da demo: rode o `install.sh` na placa |
| Coletor "inactive" | `sudo systemctl start sysopai-collector` na placa |
| LLM "offline" | o llama.cpp não responde em 127.0.0.1:8080; a cadeia do ban [9] não vai funcionar |
| Nenhuma requisição aparece | confira se o ataque vem do namespace (10.99.0.x) e se o UFW está ativo (TUTORIAL, item 11) |
