# Approval Lens — Risk Calibration & Alert Fatigue Proposal

> Historical proposal. The implemented RC requires static confidence for a permission notice. The malformed router input in CAL-DEFI-01 retains HIGH_RISK because two high exposure findings coexist with unresolved execution. Capped Aave and unlimited CoW permits have distinct treatment. See [current results](CALIBRATION_BENCHMARK.md).

**Status:** Proposed for founder review *(no risk-engine changes implemented yet)*
**Target Release:** `v0.6.0-rc.1` (`feat/mainnet-rc`, current build `#4f308b51`)
**Product Philosophy:** **Inform without alarming. Warn without obstructing. Protect without promising.**

---

## 1. Context & Observed Problem

During live Mainnet founder testing on `app.uniswap.org` (Arbitrum One `USDC -> ETH`, `wallet_sendCalls` batch with 3 operations), Approval Lens successfully intercepted the batch before MetaMask and decoded the underlying permissions. However, the inspection sheet presented this routine DeFi workflow with:

- Red `HIGH_RISK` framing (`⚠ 2 riscos detectados · Permissão de alto risco`),
- Adversarial multicall wording (`"Aprovação ERC-20 ILIMITADA oculta dentro de multicall"` / `"descoberta oculta dentro de um lote multicall"`),
- A dark crimson primary recommendation to block (`Bloquear solicitação (Recomendado)`),
- Untranslated English sub-operation strings inside a PT-BR UI (`01 Grant UNLIMITED ERC-20...`, `02 Grant UNLIMITED Permit2...`, `03 Uniswap Universal Router swap execution...`), and
- An unlabeled Arbitrum Universal Router v2 address (`0x2d01…Fa65`) in step `02`.

---

## 2. Assessment of the Current Risk-Classification Architecture

Right now, [`src/core/analyzer.ts`](../src/core/analyzer.ts) collapses **counterparty reputation**, **permission exposure**, and **analysis confidence** into a single flat severity-max funnel (`CRITICAL | HIGH -> HIGH_RISK`, `UNKNOWN_CALLDATA | TYPED_DATA_GENERIC -> UNANALYZED`, `MEDIUM -> REVIEW_NEEDED`, otherwise `UNDERSTOOD`). That single `verdict` drives both the visual alert tone and the primary button recommendation in [`src/ui/review/main.tsx`](../src/ui/review/main.tsx).

Four concrete architectural issues cause alert fatigue on legitimate DeFi flows:

1. **Broad permissions force `HIGH_RISK` + recommended block:**
   - Any `ERC20_APPROVE` / `ERC20_INCREASE_ALLOWANCE` with `isUnlimited === true` emits a `HIGH` finding (`UNLIMITED_ERC20_APPROVAL` or `MULTICALL_HIDDEN_UNLIMITED_APPROVAL`), and any `PERMIT2_SINGLE` / `PERMIT2_BATCH` / `PERMIT2_TRANSFER_FROM` emits `HIGH` (`PERMIT2_UNLIMITED` / `PERMIT2_SIGNATURE`).
   - Because any `HIGH` finding maps straight to `verdict = 'HIGH_RISK'`, `src/ui/review/main.tsx` paints red `verdict-HIGH_RISK` chrome and makes `Block request (Recommended)` (`blockRequestRecommended`) the primary CTA—visually equating routine Uniswap `Permit2` setup with active attacks.
2. **Adversarial multicall terminology:**
   - Whenever `decoded.kind === 'MULTICALL'`, `analyzer.ts` attaches `"hidden inside multicall"` (`MULTICALL_HIDDEN_UNLIMITED_APPROVAL` in `src/core/i18n.ts`), framing transparent `EIP-5792` `wallet_sendCalls` batching as deceptive concealment.
3. **Incomplete Permit2 nuance, missing Arbitrum router label, and English leakage:**
   - On-chain `Permit2.approve(token, spender, amount, expiration)` grants a `uint160` allowance with a finite `uint48` expiration, which differs materially from perpetual ERC-20 `approve`.
   - `0x2d01…Fa65` (Arbitrum Universal Router deployment) is not yet listed in `src/data/reputation.json`, and `subActions[i].summary` comes directly from English templates in `src/core/decoders/calldata.ts` without `EN`/`PT-BR`/`ES` localization.
4. **Benchmark structure reinforces binary friction:**
   - `src/benchmark/evaluator.ts` checks `expectedVerdicts` across the 5 existing verdicts, treating `HIGH_RISK` / `REVIEW_NEEDED` on complex benign approvals as expected friction without evaluating calibration proportionality or explanation quality.

---

## 3. Proposed Three-Dimension Risk Model & `PERMISSION_NOTICE`

### A. Separate Three Orthogonal Dimensions (`InspectionResult.assessment`)

Compute and display three independent assessment axes alongside `verdict` and `findings`:

| Dimension | Values / Signals | Meaning for User |
|---|---|---|
| **Counterparty Reputation** | `KNOWN_MALICIOUS` \| `RECOGNIZED_PROTOCOL` \| `UNVERIFIED_ADDRESS` \| `EOA_ADDRESS` | *Who* receives the permission/call (`Uniswap Permit2`, `Uniswap Universal Router`, unverified contract, or EOA). Explicitly discloses that a recognized protocol is context, **not** a safety guarantee. |
| **Permission Exposure** | `NONE` \| `BOUNDED` \| `BROAD_TIME_BOUND` \| `UNLIMITED_PERSISTENT` \| `COLLECTION_WIDE` \| `WALLET_DELEGATION` | *What access* is granted, *how much* (`exact` vs `MAX_UINT256`/`MAX_UINT160`), and *how long* (`until revoked` vs explicit `expiration`). |
| **Analysis Confidence** | `DECODED_STATIC` \| `PARTIAL_ABI` \| `UNVERIFIED_CALL` | *How much* Approval Lens could verify statically (`3/3` recognized steps vs `1/3` unverified selector), preserving an honest `"no EVM state simulation"` disclosure. |

### B. Six-State Verdict / Notice Spectrum

Introduce **`PERMISSION_NOTICE`** into `Verdict` (`src/core/types.ts`) as a calm, neutral/informational tier strictly separated from amber uncertainty and red material risk:

| State | Visual Presentation (Optical Precision) | Decision Buttons | Trigger Rules |
|---|---|---|---|
| **`UNDERSTOOD`** | Subtle sage / neutral | Calm **`Proceed to wallet`** + neutral `Block` | Understood operations, bounded transfers/revokes, 0 risk indicators. |
| **`PERMISSION_NOTICE`** *(new)* | **Informational / Neutral Slate** (never red danger, never amber uncertainty) | Calm **`Proceed to wallet`** + neutral **`Cancel / Block`** *(never `"Recommended"` block)* | Understood **broad permissions** (unlimited ERC-20 approval, time-bounded Permit2 approval, or gasless Permit) granted to a **chain-scoped recognized DeFi spender/contract** on a verified network, with **zero** other risk flags (`CRITICAL`, `EOA`, unknown spender, chain mismatch, expired permission, third-party recipient, or unanalyzed step). |
| **`REVIEW_NEEDED`** | **Amber** | Cautious `Proceed` + neutral `Block` | Medium uncertainty requiring user check: bounded unknown contract interaction, unlisted network (`UNVERIFIED_NETWORK`), native value attached to contract call, `CONTRACT_DEPLOYMENT`, valid CoW intent. |
| **`HIGH_RISK`** | **Crimson / Red** | Prominent red **`Block request (Recommended)`** + guarded `Proceed` (checkbox-locked if `CRITICAL`) | Material security concerns: unlimited / `Permit2` / NFT approval to an **unknown contract or EOA**, `EIP-7702` EOA delegation, `eth_sign`, `Seaport`/`Blur`/`CoW` zero-return drains, `SIWE_DOMAIN_MISMATCH`, `TX_CHAIN_MISMATCH`, `EIP712_CHAIN_MISMATCH`, `EXCESSIVE_GAS_FEE`, `CROSS_ORIGIN_IFRAME`, `THIRD_PARTY_RECIPIENT`, `OPAQUE_CALLDATA_WITH_VALUE`. |
| **`KNOWN_MALICIOUS`** | **Crimson / Red + Lock** | Locked behind mandatory danger checkbox + **`Block request (Recommended)`** | Matched local malicious domain or drainer address. |
| **`UNANALYZED`** | **Amber** | Cautious `Proceed` + neutral `Block` | Opaque calldata (`UNKNOWN_CALLDATA`) or generic typed data (`TYPED_DATA_GENERIC`) where intent cannot be verified. |

---

## 4. Contextual & Honest Explanation Improvements

For multi-step DeFi workflows (`wallet_sendCalls` / `Multicall3` / Permit2 + swap), surface six clear facts without adversarial wording:

1. **User intent:** Neutral summary such as `"Uniswap batch swap workflow (3 steps)"` rather than `"hidden inside multicall"`.
2. **Protocol & network:** Explicit chain-scoped counterparty identity (`Arbitrum One · Uniswap Permit2 + Universal Router v2`).
3. **Assets & permissions:** Distinct summary of token allowance (`USDC` to `Permit2` `until revoked`) and protocol step (`Permit2` allowance to router + `UniversalRouter.execute`).
4. **Excess beyond current swap:** Clear statement when an approval exceeds the current operation (`"Grants unlimited USDC spending power rather than only the 0.4024 USDC swap amount"`).
5. **Residual risk after completion:** Explicit note that `"This allowance remains active after the swap and could be abused if an approved contract is later compromised—until revoked"`.
6. **Verification boundary:** Explicit statement of static decode scope (`3/3 calls decoded statically; no EVM balance-diff simulation`).

All nested `subActions` and `AssessmentSummary` strings will be localized across **`EN`**, **`PT-BR`**, and **`ES`**.

---

## 5. Before-and-After UI Preview (Observed Uniswap Arbitrum Scenario)

```text
BEFORE (Current Screenshot)                          AFTER (Proposed Calibration — Optical Precision)
─────────────────────────────────────────────────    ─────────────────────────────────────────────────
app.uniswap.org            Arbitrum · MetaMask       app.uniswap.org            Arbitrum · MetaMask
Conta 0x1111…1111             wallet_sendCalls       Conta 0x1111…1111             wallet_sendCalls

[CRIMSON] ⚠ 2 riscos detectados · Alto risco         [SLATE / INFO] ⓘ Aviso de permissão · Ampla
Transação em lote (Multicall)                        Troca em lote na Uniswap (3 etapas)
"Você está executando um lote agrupado de 3          "Prepara permissões de USDC via Permit2 e executa
operações... Confira em busca de aprovações          uma troca no Universal Router na rede Arbitrum."
ocultas."
                                                     ┌─ EXPOSIÇÃO DA PERMISSÃO (Oat Pod) ────────────┐
┌─ MAIOR EFEITO DO LOTE (Oat Pod) ───────────┐       │  Acesso amplo: Ilimitado USDC                 │
│  Ilimitado USDC                            │       │  Permit2:     0x0000…8BA3 (contínuo até revogar)│
│  Spender:  Uniswap Permit2 · 0x0000…8BA3   │       │  Router:      Uniswap v2 · 0x2d01…Fa65 (Permit2)│
│  Token:    USDC · 0xaf88…5831              │       │  Confiança:   Decodificação estática (3/3 etapas)│
└────────────────────────────────────────────┘       └───────────────────────────────────────────────┘

Sequência de operações (3)                           Sequência de operações (3) · PT-BR
01 Grant UNLIMITED ERC-20 spending approval...       01 Aprova uso contínuo de USDC para Permit2 (0x0000…8BA3)
02 Grant UNLIMITED Permit2 on-chain approval...      02 Autoriza Universal Router (0x2d01…Fa65) no Permit2 (expira em …)
03 Uniswap Universal Router swap execution...        03 Executa troca no Uniswap Universal Router (1 comando)

Evidências de segurança (4)                          Escopo e avisos (3)
[CRIMSON] ⚠ Aprovação ERC-20 ILIMITADA oculta...    [INFO] • Permissão excede esta troca: o acesso ilimitado
          "...descoberta oculta dentro de multicall"           a USDC continua ativo até ser revogado.
                                                     [INFO] • Contraparte reconhecida (Permit2 / Uniswap v2)
                                                              não garante segurança contra falhas futuras.
                                                     [LIMITAÇÃO] Sem simulação completa de estado EVM.

[ CRIMSON: Bloquear solicitação (Recomendado) ]       [ Neutro: Cancelar / Bloquear ] [ Brand: Prosseguir para carteira ]
  [ Neutro: Prosseguir para a carteira ]
```

---

## 6. Preservation of Genuine Warnings & Existing Protections

Calibration **never** trades away security guarantees:

1. **Zero blind whitelisting by domain or protocol name:**
   - Visiting `app.uniswap.org` or calling `Permit2` **never** downgrades `CRITICAL` flags (`KNOWN_MALICIOUS_*`, `EIP7702_*`, `RAW_ETH_SIGN`, `SEAPORT_ZERO_CONSIDERATION_DRAIN`, `COW_ZERO_BUY_DRAIN`, `BLUR_ZERO_PRICE_DRAIN`) or structural `HIGH` flags (`EOA_SPENDER_DETECTED`, `THIRD_PARTY_RECIPIENT`, `SIWE_DOMAIN_MISMATCH`, `TX_CHAIN_MISMATCH`, `EIP712_CHAIN_MISMATCH`, `EXCESSIVE_GAS_FEE`, `CROSS_ORIGIN_IFRAME`, `OPAQUE_CALLDATA_WITH_VALUE`).
2. **Spender-level verification on every permission:**
   - An unlimited `ERC20.approve` or `Permit2` signature granting access to an **unverified/unknown contract** or an **EOA** remains **`HIGH_RISK`** (`KNOWN_MALICIOUS` if flagged), even if initiated on `app.uniswap.org` or wrapped inside `Permit2`.
   - Even one unverified step (`UNKNOWN_CALLDATA`) inside a 3-step `wallet_sendCalls` batch disqualifies `PERMISSION_NOTICE` and surfaces `UNANALYZED` or `HIGH_RISK`.
3. **Hard security controls preserved untouched:**
   - `CRITICAL` danger-acknowledgment lock (`requiresDangerAck`), `--beta` Sepolia enforcement (`PendingSessionStore`), private `MessageChannel` isolation, TOCTOU SHA-256 verification, pre-handoff `accountsChanged`/`chainChanged` invalidation, and `CAIP-348` / `EIP-6963` / `EIP-1193` interception remain unchanged.

---

## 7. Expanded Evaluation & Implementation Plan (Upon Approval)

### Implementation Scope
1. **Types & Chain-Scoped Registry ([`src/core/types.ts`](../src/core/types.ts), [`src/data/reputation.json`](../src/data/reputation.json)):**
   - Add `'PERMISSION_NOTICE'` to `Verdict` and add structured `AssessmentSummary` (`counterparty`, `exposure`, `confidence`) to `InspectionResult`.
   - Add verified Arbitrum / L2 Universal Router v2 contract entries with explicit chain scoping.
2. **Analyzer, Permit2 Nuance & Localization ([`src/core/analyzer.ts`](../src/core/analyzer.ts), [`src/core/decoders/calldata.ts`](../src/core/decoders/calldata.ts), [`src/core/i18n.ts`](../src/core/i18n.ts)):**
   - Implement the 3-dimension assessment and `PERMISSION_NOTICE` classification (strictly gated on recognized chain-scoped spenders across all broad permissions + zero material/unverified flags).
   - Remove adversarial `"hidden inside multicall"` phrasing on standard DeFi batches, surface Permit2 `expiration`, and localize `subActions` and `AssessmentSummary` across `EN`, `PT-BR`, and `ES`.
3. **Optical Precision Review UI ([`src/ui/review/main.tsx`](../src/ui/review/main.tsx), [`src/ui/styles.css`](../src/ui/styles.css)):**
   - Add informational slate styling for `.verdict-PERMISSION_NOTICE` (Light & Dark themes), display the 3 assessment dimensions + residual-risk disclosure, and use calm **`Cancel / Block`** + **`Proceed to wallet`** CTAs for `PERMISSION_NOTICE`.
4. **Expanded 4-Strata Evaluation Benchmark ([`src/benchmark/corpus.ts`](../src/benchmark/corpus.ts), [`src/benchmark/evaluator.ts`](../src/benchmark/evaluator.ts), `tests/`):**
   - Expand the corpus with controlled fixtures covering all 4 strata:
     1. *Ordinary legitimate transactions* -> must resolve `UNDERSTOOD`.
     2. *Legitimate DeFi with broad permissions* (Uniswap Mainnet/Arbitrum `Permit2` + `UniversalRouter` unlimited or time-bounded batches) -> must calibrate to `PERMISSION_NOTICE` with broad-exposure & residual-risk disclosures present.
     3. *Ambiguous / insufficiently understood requests* (unknown selector, unlisted chain, partial batch decode, generic typed data) -> must stay `REVIEW_NEEDED` or `UNANALYZED`.
     4. *Confirmed dangerous requests* (all 32 existing attack fixtures + poisoned spender via Permit2/Multicall + `app.uniswap.org` domain paired with unknown/EOA spender or third-party recipient) -> must stay `HIGH_RISK` / `KNOWN_MALICIOUS` (`0` silent misses, `100%` attack recall preserved).
   - Run full `npm run typecheck`, `npm test`, `npm run benchmark`, `npm run build`, `npm run test:e2e`, and `npm run verify:mainnet` after implementation.
