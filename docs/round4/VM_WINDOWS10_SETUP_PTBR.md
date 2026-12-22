# Guia de Instalação e Execução da VM Descartável (Windows 10 · Rodada 4.1.1)

Este guia prepara uma máquina virtual (VM) Linux descartável no seu **desktop Windows 10** a partir do ZIP do commit no GitHub, sem depender de arquivos locais ignorados pelo Git, sem `.env`, sem chaves e sem alterar o Windows.

> **Importante:** Use um hipervisor já disponível no Windows 10 (VirtualBox ou Hyper-V). Não habilite recursos do Windows nem altere boot/rede do host sem confirmar o impacto antes.

## 1. Preparação do pacote sanitizado no PC Windows 10 (a partir do ZIP do GitHub)

1. Baixe e extraia o ZIP do commit confirmado no GitHub (`approval-lens-<SHA>/`).
2. Abra um terminal dentro da pasta extraída (`approval-lens-<SHA>`) e gere o pacote sanitizado autocontido para a VM:

```bash
npm ci && npm run build:mainnet && npm run agents:round4:prepare-vm
```

Esse comando:
- compila `dist-mainnet/` de forma determinística (`#9a806c86`);
- confere automaticamente todos os **17 arquivos** contra `evaluation/round4/hashes/mainnet-9a806c86.sha256`;
- monta a pasta sanitizada `qa-local/vm-bundle-round4_1/` contendo **apenas** `package.json`, `package-lock.json`, `scripts/round4/`, `evaluation/round4/` (sem `private/`), `src/`, `public/`, `chrome-mainnet/` (`#9a806c86`) e `hashes/mainnet-9a806c86.sha256` (zero `.git`, zero `.env`, zero credenciais, zero perfis).

## 2. Isolamento obrigatório da VM Linux

- **Sistema convidado:** Ubuntu Desktop 24.04 LTS ou Debian 12 (XFCE), 2–4 vCPUs, 4–8 GB RAM, disco dinâmico 35 GB, usuário comum **sem privilégios administrativos**.
- **Desative todos os compartilhamentos:** pastas compartilhadas, clipboard, arrastar/soltar e USB.
- **Rede NAT isolada:** nunca use rede em ponte (*Bridged*); bloqueie acesso à rede privada (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), ao host Windows e a `169.254.169.254`.
- **Snapshot limpo:** após instalar Node.js 20+ e Chromium do Playwright dentro da VM, tire o snapshot `round4-1-clean-base`.

## 3. Execução do piloto visível (`--headed`) dentro da VM

Transfira apenas a pasta sanitizada `vm-bundle-round4_1/` para o usuário comum da VM e execute:

```bash
cd vm-bundle-round4_1 && \
(cd chrome-mainnet && sha256sum -c ../hashes/mainnet-9a806c86.sha256) && \
npm ci && \
npx playwright install chromium && \
npm run agents:round4:check && \
npm run agents:round4:pilot -- --headed
```

### O que observar visualmente na sessão gráfica (`--headed`)
1. **Foco e sobreposição (z-order):** ao clicar no botão `Revoke` no `Revoke.cash`, confirme visualmente que a janela `review.html` do Approval Lens abre em primeiro plano sobre a aba do navegador (sem ficar escondida atrás do Chromium).
2. **Identidade visível:** confirme `#9a806c86` no rodapé do popup/extensão e que a operação exibida corresponde a revogação (`ERC20_APPROVE`, valor `0`, origem `https://revoke.cash`).
3. **Encerramento limpo:** ao clicar em **Block request**, confirme que `review.html` fecha imediatamente, que o foco retorna sem travar a página e que o resumo final imprime `Live Pilot: CONFIRMED` e `forwarded=0`.

## 4. Retorno controlado dos resultados

Cada execução grava em pasta própria `agents-results/round4/runs/<runId>/`. Traga da VM **apenas** `pilot-evaluation.json` e `pilot-report.md` (ou `evaluation.json` e `evaluation-report.md`), sem perfis nem capturas brutas, e restaure o snapshot `round4-1-clean-base`.
