# Guia de Instalação e Execução da VM Descartável (Windows 10 · Rodada 4)

Este guia prepara uma máquina virtual (VM) Linux descartável no seu **desktop Windows 10** para executar os agentes da Rodada 4 do Approval Lens em navegador visível, com isolamento estrito e orçamento zero.

> **Importante:** Antes de habilitar o Hyper-V ou alterar recursos do Windows/BIOS/rede do host, confirme que você autoriza essa mudança no desktop. Se o **VirtualBox** ou **Hyper-V** já estiver instalado no Windows 10, prefira usar o hipervisor já disponível.

## 1. Requisitos estimados da VM

*(Valores iniciais estimados — ajuste conforme a capacidade real do seu desktop Windows 10.)*

- **Sistema convidado:** Ubuntu Desktop 24.04 LTS (64-bit, com interface gráfica) ou Debian 12 com ambiente gráfico leve (XFCE).
- **CPU:** 2 a 4 vCPUs.
- **Memória RAM:** 4 a 8 GB.
- **Disco:** 35 GB dinâmico.
- **Usuário na VM:** conta comum **sem privilégios administrativos** para executar o navegador e os scripts de QA.

## 2. Regras de isolamento obrigatório (antes de ligar a VM)

1. **Desative todos os compartilhamentos com o Windows:**
   - Pastas compartilhadas: **Desativadas**.
   - Área de transferência (clipboard) compartilhada: **Desativada**.
   - Arrastar e soltar (drag-and-drop): **Desativado**.
   - Dispositivos USB compartilhados: **Desativados**.
2. **Rede isolada (NAT):**
   - Use modo **NAT** (nunca use rede em ponte / *Bridged*).
   - Bloqueie o acesso do convidado à rede local privada (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), ao host Windows e a serviços de metadados (`169.254.169.254`).
3. **Sem contas pessoais ou credenciais na VM:**
   - **Não** faça login no GitHub, Google/Chrome Sync ou MetaMask pessoal.
   - **Não** copie `.git`, `.env`, chaves SSH, carteiras ou pastas pessoais do host.
4. **Separe instalação e execução:**
   - **Etapa de instalação:** atualize o Linux (`sudo apt update && sudo apt upgrade -y`), instale Node.js 20+ e dependências do Chromium/Playwright (`npx playwright install chromium && npx playwright install-deps chromium`).
   - **Snapshot limpo:** desligue a VM e tire um **snapshot limpo** (`round4-clean-base`) antes de iniciar qualquer teste.

## 3. Transferência controlada para o convidado

No ambiente confiável (Mac ou pasta limpa no Windows), monte um pacote contendo **apenas**:

- Os arquivos da pasta de teste da Rodada 4 (`package.json`, `package-lock.json`, `scripts/round4/`, `evaluation/round4/`, `src/` apenas para modo `DECODER_ONLY` quando aplicável, sem `.git` nem `.env`);
- A cópia intacta de `report-previews/round-4-9a806c86/chrome-mainnet/` e `report-previews/round-4-9a806c86/hashes/mainnet-9a806c86.sha256`.

Verifique os hashes dentro da VM antes de qualquer execução:

```bash
cd report-previews/round-4-9a806c86/chrome-mainnet
sha256sum -c ../hashes/mainnet-9a806c86.sha256
```

Todos os **17 arquivos** devem retornar `OK`. Se algum divergir, interrompa e não rotule a build como `#9a806c86`.

## 4. Execução na VM (comandos únicos)

Com usuário sem privilégios administrativos na VM, em sessão gráfica (navegador visível na primeira rodada):

```bash
# 1. Conferir pré-requisitos, build #9a806c86 e dataset
npm run agents:round4:check

# 2. Executar piloto em modo visível (5 casos históricos + 1 verificação em dApp oficial)
npm run agents:round4:pilot -- --headed

# 3. Se o piloto passar (0 assinaturas, 0 transmissões, 0 consultas externas da extensão), rodar avaliação completa
npm run agents:round4:evaluate -- --headed
```

### Regras de parada durante a execução

- Não instale MetaMask real nem importe seed/chave privada.
- Não acesse sites de phishing ativos nem interaja com contratos maliciosos na rede.
- Se aparecer pedido de login, CAPTCHA, carteira real ou redirecionamento fora da lista oficial (`revoke.cash`, `swap.cow.fi`, `app.uniswap.org`, `stake.lido.fi`), o executor interrompe automaticamente o cenário e registra o motivo.

## 5. Retorno controlado dos resultados

Traga da VM para o ambiente confiável **apenas** os arquivos sanitizados:

- `evaluation/round4/latest-evaluation.json`
- `docs/round4/ROUND_4_EVALUATION_REPORT.md`

**Nunca** traga de volta da VM: perfis do Chromium, capturas brutas não revisadas, vídeos, traces completos ou logs que possam conter dados pessoais ou endereços não sanitizados. Depois de coletar o resultado sanitizado, restaure o snapshot `round4-clean-base`.
