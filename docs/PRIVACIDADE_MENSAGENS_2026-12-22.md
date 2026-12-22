# Approval Lens · Privacidade das mensagens

**Candidata local #5ce66200** · Mainnet RC 0.6.0-rc.1 · `fix/message-export-privacy`. Base #a19d3b67, commit `a86108b`. A cópia recompilada da base coincidiu com os arquivos da extensão anterior.

## Reprodução e correção

Uma mensagem com os 40 dígitos da conta sem `0x` aparecia por inteiro no JSON e nos três HTML. Reproduzido antes da alteração com duas contas fictícias, `personal_sign` em texto e em hexadecimal UTF-8 e `eth_signTypedData_v4` genérico. O impacto demonstrado é a identificação da conta ao compartilhar o arquivo. Mantenha exportações antigas privadas.

O exportador comum da janela e do histórico, em `src/core/report.ts`, reúne a conta ativa, o titular da consulta e os titulares das ações aninhadas. Ele mascara as sequências hexadecimais conhecidas com ou sem prefixo, independentemente da caixa. Se um registro antigo não tiver identificador de conta disponível, a prévia livre desses tipos de mensagem é omitida. Chamadas opacas continuam sem prévia. O pedido original permanece disponível para revisão local.

Os testes preservam endereço público distinto, hash, veredito e decisão. Os exemplos `04b`, `cow-capped` e `cow-unlimited` agora usam `https://swap.cow.fi`. Só os dados de teste dessas origens mudaram. A extensão continua registrando a origem recebida.

## Resultados em cópias isoladas

| Verificação | #a19d3b67 | #5ce66200 |
|---|---:|---:|
| Suíte unitária de cada versão | 172/172 | 185/185 |
| Novos testes de privacidade, isolados | 4/13 | 13/13 |
| Suíte Chromium MV3 de cada versão | 38/38 | 41/41 |
| Novos testes de downloads, isolados | 0/3 | 3/3 |
| Histórico e calibração | 64/64 e 22/22 | 64/64 e 22/22 |

Os testes novos já estão incluídos nos totais da candidata. Os quatro controles do caso 07 passaram nas duas versões, incluindo lote e prévia legada. Os 86 vereditos coincidem por identificador. TypeScript e builds de desenvolvimento, beta e Mainnet passaram. Os pacotes congelados e o ZIP anterior foram conferidos por SHA-256.

- `tests/message-privacy.test.ts` e `tests/messageFixtures.ts` verificam JSON e HTML inteiros, inclusive blocos ocultos, repetições, prefixo, endereços públicos e dados antigos.
- `e2e/mainnet.spec.ts` usa um provedor simulado em Chromium. Em PT-BR, EN e ES, o teste abre a revisão, baixa JSON e HTML, confere o texto original, bloqueia e repete os downloads no histórico. Verifica a build compilada, o hash e a ausência de encaminhamento. RPC e ABI permanecem desligados nesses testes. A recuperação da janela pendente e os prazos de 05b seguem cobertos pela suíte.
- `node scripts/preview-html-reports.mjs --round-2 --check` gera 27 cenários em três idiomas. Foram conferidos 81 conjuntos JSON/HTML/PDF, incluindo os hashes extraídos dos PDFs com PDFKit. Os exemplos do gerador usam `dev`. Os exemplos anteriores de Aave e Revoke.cash usam respostas RPC simuladas. A verificação de renderização cobre dois temas, quatro larguras e impressão offline sem JavaScript.

A máscara cobre endereços conhecidos na representação hexadecimal testada. Uma mensagem livre pode conter outros dados pessoais. Revise o conteúdo antes de compartilhar. Nenhuma carteira real, assinatura ou transmissão foi usada. A revisão independente de segurança, CoW de 1,2 USDC, V4 na Arbitrum e a ponte direta de USDC seguem pendentes de validação externa ou manual.
