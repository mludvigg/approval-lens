# Guia de Instalação e Execução da VM Descartável (Windows 10 · Rodada 4.1)

Este guia prepara uma máquina virtual (VM) Linux descartável no seu **desktop Windows 10** para executar os agentes da Rodada 4.1 do Approval Lens em navegador visível (`--headed`), com isolamento estrito e orçamento zero.

> **Importante:** Antes de habilitar o Hyper-V ou alterar recursos do Windows/BIOS/rede do host, confirme que você autoriza essa mudança no desktop. Se o **VirtualBox** ou **Hyper-V** já estiver instalado no Windows 10, prefira usar o hipervisor já disponível.

## 1. Hipótese que a VM vai testar (pós-Rodada 4.1 no Mac)

No Mac (em Chromium headless descartável), o piloto interativo em `https://revoke.cash` já percorreu e bloqueou todas as 5 etapas (`visit` → clique real em `Revoke` com provedor sem chaves → pedido `eth_sendTransaction` correlacionado à origem `https://revoke.cash` → abertura de `review.html` na `#9a806c86` → bloqueio confirmado com `0` encaminhamentos).

A VM Linux gráfica no Windows 10 testará especificamente:
1. O comportamento visual em sessão gráfica real (`--headed`): foco/sobreposição da janela `review.html`, acordar do service worker MV3 e bloqueio interativo em ambiente Linux sem privilégios administrativos e isolado da rede local do host.
2. As observações pendentes de interface multi-etapas em dApps oficiais (comparação do formulário da CoW Swap com o Permit, rota Uniswap V4 na Arbitrum e diferença entre cotação e entrega final na ponte), sem forçar rotas nem assinar pedidos.

## 2. Requisitos estimados da VM

*(Valores iniciais estimados — ajuste conforme a capacidade real do seu desktop Windows 10.)*

- **Sistema convidado:** Ubuntu Desktop 24.04 LTS (64-bit, com interface gráfica) ou Debian 12 (XFCE).
- **CPU:** 2 a 4 vCPUs.
- **Memória RAM:** 4 a 8 GB.
- **Disco:** 35 GB dinâmico.
- **Usuário na VM:** conta comum **sem privilégios administrativos**.

## 3. Regras de isolamento obrigatório

1. **Desative todos os compartilhamentos com o Windows:** pastas compartilhadas, área de transferência (clipboard), arrastar e soltar e dispositivos USB.
2. **Rede isolada (NAT):** nunca use rede em ponte (*Bridged*); bloqueie acesso à rede local privada (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), ao host Windows e a serviços de metadados (`169.254.169.254`).
3. **Sem contas pessoais ou credenciais na VM:** não faça login no GitHub, Google/Chrome Sync ou MetaMask pessoal; não copie `.git`, `.env`, chaves SSH ou carteiras.
4. **Snapshot limpo:** após instalar Node.js 20+ e o Chromium do Playwright, desligue a VM e crie o snapshot `round4-1-clean-base` antes da execução.

## 4. Comando único de reprodução limpa do piloto (instalação + 17 hashes + piloto)

Dentro da pasta sanitizada transferida para a VM (contendo `report-previews/round-4-9a806c86/`), execute:

```bash
npm ci && \
npx playwright install chromium && \
(cd report-previews/round-4-9a806c86/chrome-mainnet && sha256sum -c ../hashes/mainnet-9a806c86.sha256) && \
npm run agents:round4:check && \
npm run agents:round4:pilot -- --headed
```

*(No macOS, substitua `sha256sum -c` por `shasum -a 256 -c`.)*

Todos os **17 arquivos** da `#9a806c86` devem imprimir `OK`, a bijeção `5/5` deve passar sem divergências, o funil de 5 etapas do `Revoke.cash` deve registrar bloqueio confirmado com `forwardedToWalletCount = 0`, e qualquer medição ausente (`NOT_MEASURED`) ou encaminhamento `> 0` reprova automaticamente o piloto.

Se o piloto aprovar, rode a avaliação completa em modo visível:

```bash
npm run agents:round4:evaluate -- --headed
```

## 5. Retorno controlado dos resultados

Traga da VM apenas os arquivos sanitizados:
- `agents-results/round4/pilot-evaluation-r4_1.json` e `pilot-report-r4_1.md`
- `evaluation/round4/latest-evaluation-r4_1.json`
- `docs/round4/ROUND_4_1_EVALUATION_REPORT.md`

Depois de coletar os arquivos sanitizados, restaure o snapshot `round4-1-clean-base`.
