# Approval Lens · Revisão de 18 de dezembro de 2026

**Candidato local para revisão** · `v0.6.0-rc.1` · build `#48cd1b57` · `feat/mainnet-rc` · base `7054b87` antes do congelamento.

[Checklist de aceitação](FOUNDER_ACCEPTANCE_CHECKLIST.md) · [Limitações e bloqueios de lançamento](KNOWN_LIMITATIONS.md)

**O Teste 10 passou na Sepolia com MetaMask real.** A validação cobriu bloqueio, encaminhamento e cancelamento. Não houve assinatura, envio de transação ou uso da carteira do fundador. A aceitação do fundador e a revisão independente de segurança continuam abertas. Nenhuma distribuição foi feita.

## Qual versão foi testada

O workspace da Orca estava em `33c66c5`. A implementação recente estava em `~/Downloads/Approval Lens`. O ZIP anterior, conferido pelo SHA-256 `62180b6e33de92b744f13f4686dca1d05f85fd4cd636bd88a57762cf1a5b93e8`, correspondia ao relatório do build `#2fea2970`. O código em andamento já produzia `#53574a0a`. Essa foi a referência para os testes iniciais, executados em cópia separada antes das correções. O identificador `#adb0e5f2` do pedido já estava desatualizado.

| Verificação | Código recebido | Candidato #48cd1b57 |
|---|---|---|
| TypeScript | Passou | Passou |
| Vitest | 97 de 99 | **114 de 114**, 11 arquivos |
| Histórico | 64 de 64 | **64 de 64**, sem mudanças de veredito ou achado |
| Calibração | 18 de 18 | **22 de 22**, quatro novos casos |
| Playwright com extensão MV3 | 21 de 22 | **28 de 28**, incluindo seis combinações de idioma e tema |
| Build | Três destinos compilados | Desenvolvimento, Sepolia restrita e Mainnet compilados |
| Dependências de produção | Sem nova medição inicial | `npm audit --omit=dev` reportou zero vulnerabilidades conhecidas |
| Empacotamento | Checksum do ZIP anterior conferido | `npm run verify:mainnet` gerou dois ZIPs idênticos e verificou instalação em perfil limpo |

As três falhas iniciais foram reproduzidas. O teste da Across comparava o token de saída da Base com Ethereum. A frase de Permit2 produzia “allowance expires Never expires”. O teste de lote esperava encontrar um aviso de decodificação parcial apenas na gaveta secundária. O teste atualizado exige o alerta visível e a indicação de rota incompleta nos detalhes.

## Matriz de aceitação

Os relatos de Aave, CoW, Lido e Uniswap vieram das notas do fundador. As linhas abaixo usam pedidos sintéticos e respostas RPC controladas, salvo o Teste 10. Os horários, identificadores de conta e valores RPC dos testes não reproduzem dados privados do fundador.

| Caso | Causa e alteração | Evidência e resultado |
|---|---|---|
| Aave local | O prazo de envio era usado como vencimento do gasto. Agora `sigDeadline` limita a apresentação da assinatura. O limite pode durar até o uso, alteração ou revogação. | **Passou** · `REVIEW_NEEDED`, Aave v3 Pool, 1 USDC, zero consultas. Datas em UTC com segundos quando relevantes. |
| Aave com RPC | O alvo do proxy ficava ambíguo. A leitura do limite anterior exige rede, token, titular e autorizado correspondentes. | **Passou em fixture** · proxy do USDC, separado da Aave. Foram testados 0, 2,3 USDC, ilimitado, resposta malformada, falha HTTP e rede divergente. Nenhuma consulta à Sourcify foi atribuída ao caso localmente decodificado. |
| CoW | A permissão ilimitada pode valer para saldos futuros conforme a lógica do contrato. O prazo longo amplia a janela de envio da assinatura. | **Passou** · `HIGH_RISK` e `BROAD_PERSISTENT` para GPv2VaultRelayer, sem correspondência maliciosa. A ordem GPv2 posterior continua sem evidência manual. |
| ERC-20 e Permit2 | A interface misturava permissões contínuas, expiração da permissão e uso único. As operações agora distinguem esses campos. | **Passou nos formatos cobertos** · aprovação ERC-20 sem vencimento inventado, PermitSingle com dois prazos, SignatureTransfer por nonce e separação de uma retirada já autorizada pelo roteador. |
| Lido local | Faltava a assinatura canônica de staking. O decodificador exige Ethereum, endereço stETH e tamanho exato de `submit(address)`. | **Passou** · 0,00013 ETH e `_referral` identificados, `REVIEW_NEEDED`, zero consultas. Outra rede, outro endereço ou bytes extras mantêm a chamada opaca com ETH em alto risco. |
| Lido com consultas | O selo local era usado para ABI externa. A origem agora segue o mecanismo efetivamente usado. | **Passou em fixture** · ABI local com proxy observado por RPC. Outro contrato com o mesmo seletor percorreu o caminho da Sourcify com resposta simulada. Nenhuma quantidade de stETH foi projetada. |
| Uniswap, três etapas | Um aviso neutro podia sobreviver a comandos não resolvidos. A permissão ERC-20 para Permit2 e a permissão de Permit2 para o roteador agora são apresentadas separadamente. | **Passou** · execução malformada e subplano V4 com duas permissões ilimitadas preservam `HIGH_RISK`. A tela mantém o bloqueio recomendado. |
| Uniswap, duas etapas | O texto podia incluir uma aprovação ERC-20 ausente. A descrição é montada a partir das permissões decodificadas. | **Passou** · só Permit2 e execução V4. Destino não verificado quando faltam dados. O teste de swap V3 continua exibindo 0,01 ETH e mínimo declarado de 29,5 USDC. |
| Ponte | A máscara de seis bits confundia `0x40` com `0x00`. A versão verificada usa sete bits. O destino orienta a identificação do ativo e do destinatário. | **Passou em fixture** · Across direto Ethereum → Base e comando Across do Universal Router v2.1.2 Arbitrum → Ethereum. Outras implantações não recebem esse destino. Não há comprovação de liquidação. |
| Privacidade e evidência | Configuração de consulta, execução, erro, cache e etapa ignorada eram fáceis de confundir. | **Passou nos casos testados** · a consulta de rede precede a leitura da permissão. O limite solicitado nunca substitui uma leitura indisponível. O relatório filtra dados de conta e URLs. |
| Proteções anteriores | As ações críticas continuam exigindo confirmação. | **Passou** · testes de integridade, conta/rede, encerramento da janela, expiração de cinco minutos e reinício do serviço MV3. |
| Idiomas e temas | Corrigidos textos de permissão, cadastro, origem e consultas. A barra de decisão permanece acessível durante a rolagem. | **Passou para Aave** · seis testes em 480 × 760 verificam valor, horário, tema, largura, controles e rejeição antes da carteira. Cobertura adicional por testes de texto em três idiomas. |

## Teste 10 · MetaMask real, Sepolia

**Passou em 18/12/2026** com o ZIP do build `#48cd1b57`. [Registro sanitizado da execução](docs/reports/founder/test10.txt) · [Roteiro](scripts/verify-sepolia-cancel.mjs).

O comando `npm run verify:sepolia-cancel` reaproveita os auxiliares do roteiro anterior do Antigravity. O antigo `agents:metamask` confirma e transmite uma transação no fluxo histórico e não foi executado. A execução atual foi conduzida pelo Codex via Playwright. Não houve LLM de decisão, simulado ou ao vivo.

1. O teste verificou os arquivos de MetaMask 13.60.0 e do candidato, descompactou ambos e abriu um perfil temporário. Criou uma carteira descartável sem importar chave. O laboratório do projeto rodou em `127.0.0.1` com porta temporária. A conta única da MetaMask e o provedor RPC independente confirmaram o contexto de Sepolia, `0xaa36a7` (11155111). Saldo e nonce pendente iniciais iguais a zero.
2. O cenário local `nftApproveAll` do Test Lab acionou o bloqueio crítico. O botão de prosseguir estava desabilitado. Após **Block**, o dApp recebeu `4001`, não surgiu janela de confirmação da MetaMask, a consulta à tela de pedidos retornou a carteira ociosa e o nonce permaneceu zero. Foi usado o cenário sintético de NFT do laboratório, sem executar contrato de terceiros.
3. A extensão reteve um pedido de transferência de 0,00001 SepoliaETH para a própria conta. A MetaMask estava ociosa antes de **Proceed**. Depois, a carteira mostrou a origem exata do laboratório, a mesma conta nos dois lados e o valor solicitado. **Cancelar** na MetaMask devolveu `4001`. Nova consulta mostrou a carteira ociosa, saldo zero e nonce pendente zero.
4. As tentativas preliminares revelaram diferenças na marcação da opção de métricas e na localização da confirmação. O teste final aceitou vírgula ou ponto decimal, verificou os dois campos de conta e pressionou apenas o botão de cancelamento na confirmação. Os perfis temporários foram descartados.

Essas observações distinguem rejeição pela extensão de cancelamento na carteira. O nonce isolado não comprovaria ausência de assinatura. Não houve confirmação de transação, hash de envio, recibo, mudança de saldo ou perda evitada mensurada.

## Calibração e regressões

[Comparação exata dos vereditos e achados](docs/reports/founder/deltas.json) · [64 casos históricos](docs/BENCHMARK.md) · [Quatro grupos de calibração](docs/CALIBRATION_BENCHMARK.md).

A comparação executou os dois analisadores e confrontou as listas de identificadores e severidades, incluindo repetições. Dos 82 casos em comum, **81 mantiveram o veredito e todos mantiveram os achados**. A única transição foi `CAL-DEFI-01`, de `PERMISSION_NOTICE` para `HIGH_RISK`. A entrada de comando malformada impedia concluir a análise do swap. Foram mantidos dois achados altos de permissão ilimitada, uma limitação média e três identificações locais informativas. O identificador histórico `MULTICALL_HIDDEN_UNLIMITED_APPROVAL` permanece para compatibilidade, sem atribuir intenção de ocultação ao lote.

- Histórico de 64 casos sem alteração de fixtures. Houve zero omissões silenciosas em 32 pedidos perigosos, 30 alertas altos ou críticos e zero falsos alertas nos 26 benignos comuns.
- Calibração com 22 casos. Um dos cinco comuns recebeu revisão, o permit limitado da Aave. Dos cinco casos legítimos de acesso amplo, três receberam aviso neutro e dois continuaram em alto risco. Houve zero omissões nos cinco perigosos. Os sete restantes cobrem incerteza ou análise parcial.
- Entradas adicionadas: `CAL-AAVE-PERMIT` e `CAL-LIDO` em revisão, `CAL-COW-PERMIT` e `CAL-V4-TWO` em alto risco. O arquivo de diferenças discrimina cada achado.
- São resultados de um conjunto controlado. Não estimam a taxa de detecção em tráfego real.

## Comparação visual

Capturas do mesmo pedido local de 1 USDC. A referência é o ZIP anterior extraído em pasta limpa. A data futura de março de 2030 permite comparar a formatação com precisão de segundos. O teste de calibração da Aave usa 18/12/2026.

| Idioma | Claro | Escuro |
|---|---|---|
| Português | [Antes](docs/reports/founder/before/aave-pt-BR-light.png) · [Depois](docs/reports/founder/after/aave-pt-BR-light.png) | [Antes](docs/reports/founder/before/aave-pt-BR-dark.png) · [Depois](docs/reports/founder/after/aave-pt-BR-dark.png) |
| English | [Before](docs/reports/founder/before/aave-en-light.png) · [After](docs/reports/founder/after/aave-en-light.png) | [Before](docs/reports/founder/before/aave-en-dark.png) · [After](docs/reports/founder/after/aave-en-dark.png) |
| Español | [Antes](docs/reports/founder/before/aave-es-light.png) · [Después](docs/reports/founder/after/aave-es-light.png) | [Antes](docs/reports/founder/before/aave-es-dark.png) · [Después](docs/reports/founder/after/aave-es-dark.png) |

## Arquivos, origem e limites

- `src/core/decoders/`, `analyzer.ts`, `calibration.ts`, `rpc.ts`, `types.ts` e `report.ts` tratam da interpretação e das evidências. `format.ts`, `i18n.ts`, `src/ui/review/main.tsx` e `styles.css` tratam do texto e da apresentação. O trabalho local recebido também continha alterações de transporte, marca, popup e build. Elas foram preservadas.
- `tests/founder.test.ts`, testes de calibração, decodificadores e segurança, `e2e/mainnet.spec.ts`, `src/benchmark/calibration.ts` e os roteiros de verificação registram a cobertura. [Arquitetura e fontes dos contratos](docs/ARCHITECTURE.md) · [Modelo de ameaças](docs/THREAT_MODEL.md) · [EIP-2612](https://eips.ethereum.org/EIPS/eip-2612) · [Permit2 AllowanceTransfer](https://developers.uniswap.org/docs/protocols/permit2/concepts/allowance-transfer) · [SignatureTransfer](https://developers.uniswap.org/docs/protocols/permit2/concepts/signature-transfer).
- A análise não simula a EVM, não garante entrega na ponte e não decodifica integralmente os subplanos V4. O comando de ponte foi validado em uma fixture do roteador específico. Sem o payload original não é possível afirmar que a operação do fundador usou esse comando. Consultas diretas de limite não cobrem o estado interno do Permit2 nem agregam lotes. Um RPC pode fornecer respostas incorretas.
- A revisão visual completa se concentrou na Aave. Os demais fluxos têm cobertura parcial de localização, com identificadores técnicos e exportação HTML em inglês. Não houve reteste em dApps públicos nem validação de uma ordem GPv2 real. Cada janela cobre apenas o pedido interceptado.

## Pacote local

[ZIP do candidato](release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip) · [Checksum](release-mainnet/SHA256SUMS.txt) · [Pasta extraída para revisão](release-mainnet/review-48cd1b57/)

`0069b2ba9f6e736cea44f659a750a158cf441e0ce1b88b6204f9226614ec7d5e` · 262.339 bytes · 16 arquivos · permissão `storage`, sem permissões de host. A pasta extraída antiga, sem o identificador do build, foi preservada e está desatualizada. Os artefatos de distribuição são locais e ignorados pelo Git.

A branch `main` e a tag `v0.5.0-rc.1` resolvem para `53097c486d38cc692ed3e3a74804b2017b3847a5`. O ZIP congelado da Sepolia passou na verificação de SHA-256 com `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`.
