# Approval Lens · QA de 21/12/2026

**Build local #a544c09f** · `feat/founder-post-html-qa`, a partir do HTML `b7b98d6` (#27ae007d). Versão mantida. Para repetir o roteiro no Chrome, carregue a pasta descompactada [chrome-mainnet](../report-previews/post-qa-a544c09f/chrome-mainnet/). Esse perfil foi testado com o provedor simulado. O [perfil Development](../report-previews/post-qa-a544c09f/chrome-dev/) também foi compilado.

[Exemplos sintéticos HTML, JSON e PDF](../report-previews/post-qa-a544c09f/exemplos/index.html) · [Capturas dos dois temas](../report-previews/post-qa-a544c09f/capturas-sinteticas/) · [Antes](../report-previews/post-qa-a544c09f/comparacao-b7b98d6.json) · [Depois](../report-previews/post-qa-a544c09f/comparacao-a544c09f.json). Evidências locais fora do Git, sem carteira real. Os exemplos reproduzem condições do roteiro. Valores, taxas e comandos não visíveis nas capturas originais são dados de teste.

## Antes e depois

| Pedido sintético | HTML aprovado e revisão anterior | Após a correção |
|---|---|---|
| Revoke.cash, USDC | 66 ativos junto de “No ongoing permission”. O token conferia reconhecimento ao terceiro. | 66 atuais, 0 solicitados, efeito condicional. Terceiro desconhecido. Bloqueio sem confirmação. `UNDERSTOOD`. |
| Ethereum, 3 chamadas | `HIGH_RISK`, dois alertas altos, texto genérico sobre rede de destino. | USDC → Permit2 ilimitado até revogação. Permit2 → Universal Router v2.1.2, máximo uint160 até 20/01/2027 19:58:03 UTC. Troca parcial. Mesmos dois alertas. |
| Arbitrum One, 2 chamadas | `HIGH_RISK`, um alerta alto e a mesma ambiguidade de rota. | Permit2 → Universal Router v2.1.2 até 20/01/2027 19:59:39 UTC, depois troca parcial. Um alerta. Nenhuma nova autorização ERC-20 no lote. Estado anterior desconhecido. |
| PermitBatchTransferFrom | O máximo de WETH aparecia como USDC ilimitado. | 1,2 USDC e WETH ilimitado separados, uso único. `HIGH_RISK` preservado. |
| CoW ETH Flow | `HIGH_RISK` por chamada opaca com ETH. | `REVIEW_NEEDED` para tupla válida. 0,000135 ETH de venda + 0,000001 de taxa, mínimo integral de 0,131839 USDC. Sem confirmação de execução. |

O risco dos lotes vem da amplitude das permissões. A análise parcial acrescenta incerteza. Nenhuma das duas evidências comprova intenção maliciosa. A recomendação de bloquear permanece. As capturas não identificam o valor ou os comandos exatos das trocas. A rota com 1 USDC e conversão final de WETH é um teste separado.

## Arquivos e validação

- `src/core/decoders/{typedData,calldata,universalRouter,v4,ethFlow}.ts` e `types.ts` preservam itens, papéis, destinatários, limites, prazos e etapas condicionais. `analyzer.ts` e `calibration.ts` vinculam a consulta e a reputação ao endereço correto e mantêm alertas independentes.
- `src/core/{inspectionFacts,format,i18n,report}.ts` e `htmlReport/{model,messages,render}.ts` compartilham valores, horários e evidências. Redação antes da exportação, comparação de endereços completos antes da máscara. JSON `approval-lens-report/v1` com campos opcionais e inteiros em strings.
- `src/ui/{review,popup}/main.tsx` e `styles.css` separam decisão, risco, consultas e detalhes da sessão. Nenhuma alteração no encaminhamento, armazenamento, permissões, dependências ou limiares.
- `tests/{postHtmlFixtures,post-html.test,htmlReportFixtures,html-report.test,founder.test,calibration.test}.ts`, `e2e/mainnet.spec.ts` e `scripts/preview-html-reports.mjs` reproduzem os casos. As asserções antigas sobre rede de destino agora exigem saída desconhecida em trocas sem ponte. O teste de perda de detalhes continua cobrindo o formato histórico.

| Verificação em cópias isoladas | Base | Candidata |
|---|---:|---:|
| TypeScript e builds dev, beta, mainnet | OK | OK |
| Vitest | 125/125 | 151/151 |
| Histórico | 64/64 | 64/64 |
| Calibração | 22/22 | 22/22 |
| Playwright MV3 | 29/29 | 35/35 |

Sem mudança de veredito nos 86 casos anteriores. Os 16 pares sintéticos têm hashes de pedido idênticos. Só mudou a ordem CoW válida, pela identificação local da função. Outra rede, contrato ou tupla inválida preservam a cautela. Os dois bloqueios consecutivos da Lido geraram IDs distintos e erro 4001 em todas as seis combinações de idioma e tema, sem encaminhamento. O histórico mostra a decisão da extensão. O teste de download comparou JSON e HTML antes da decisão e após o bloqueio.

`node scripts/preview-html-reports.mjs --post-qa --check` cobre 16 cenários × 3 idiomas, temas claro e escuro, 320/390/760/1180 px, impressão A4, conteúdo técnico e ausência de rede ou JavaScript. O Vite avisa sobre um módulo compartilhado acima de 500 kB. Os ZIPs Mainnet e Sepolia passaram em SHA-256. A pasta de revisão #48cd1b57 permaneceu idêntica a `dist-mainnet`. RC preservado em `35edff8`, SHA-256 do ZIP `0069b2ba9f6e736cea44f659a750a158cf441e0ce1b88b6204f9226614ec7d5e`.

## Fontes e limites

- CoW na Ethereum, [implantação de produção](https://github.com/cowprotocol/ethflowcontract/blob/main/broadcast/Deploy.sol/1/deployment.prod.json), [tupla](https://github.com/cowprotocol/ethflowcontract/blob/main/src/libraries/EthFlowOrder.sol), [contabilidade e validade](https://github.com/cowprotocol/ethflowcontract/blob/main/src/CoWSwapEthFlow.sol) e [contrato verificado](https://sourcify.dev/server/v2/contract/1/0xba3cb449bd2b4adddbc894d8697f5170800eadec?fields=matchId,abi,sources) 5950491. Exige chain 1, endereço completo, `0x322bba21` e tupla canônica. A ordem GPv2 assinada tem regras separadas.
- [Roteadores oficiais](https://developers.uniswap.org/docs/trading/swapping-api/supported-chains), [Ethereum](https://sourcify.dev/server/v2/contract/1/0x23617e59A5925b2A4Bf75d73ff6711cD0b29De85?fields=matchId,abi,sources) 51203261 e [Arbitrum](https://sourcify.dev/server/v2/contract/42161/0x2d01411773c8C24805306E89A41F7855C3c4Fe65?fields=matchId,abi,sources) 51204064. V4 restrito a essas versões. Wrap e unwrap são comandos externos 0x0b/0x0c. O comando externo 0x0f é reservado. Hooks, etapas opcionais, truncamento e rotas ambíguas impedem atribuir uma saída final. Limite de 20 comandos ou ações por plano e 20 saltos por caminho. Across mantém a trava de implantação.
- [USDC](https://developers.circle.com/stablecoins/usdc-contract-addresses), [Permit2](https://developers.uniswap.org/docs/protocols/permit2/concepts/allowance-transfer), [EIP-2612](https://eips.ethereum.org/EIPS/eip-2612) e [EIP-5792](https://eips.ethereum.org/EIPS/eip-5792). O indicador agregado de lote não identifica cada ativo. Consulte `subActions`. Exportações históricas sem itens não podem ser reconstruídas. Metadados desconhecidos ficam em unidades brutas. Sem simulação EVM, confirmação de preenchimento ou leitura de saldo interno de Permit2.

## Reteste pelo fundador

1. Confirmar #a544c09f no perfil isolado. Repetir Revoke com consulta desligada e ligada. Conferir valor atual, zero pedido, terceiro e recusa no site.
2. Repetir a mesma quantia da Lido após bloquear. Conferir duas revisões. Comparar Aave de 1 USDC e CoW parcial e ilimitada, prazo de apresentação, proxy do token e ordem ETH.
3. Conferir Uniswap com ETH, depois os lotes Ethereum e Arbitrum. Registrar cada autorização, destinatário, mínimo e incertezas. Testar a ponte separadamente. Se só surgir uma permissão, registrar a etapa seguinte como não alcançada.
4. Comparar HTML e JSON antes da decisão e no histórico bloqueado. Exportar antes de encerrar a sessão. Guardar capturas recortadas sem conta, abas ou URLs privadas. Verificar histórico vazio e preferências preservadas ao reabrir.

**Parar antes de qualquer assinatura ou transmissão.** Ponte manual, aceite do fundador e revisão independente de segurança seguem pendentes. Sem autorização de lançamento.
