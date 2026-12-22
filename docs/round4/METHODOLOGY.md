# Approval Lens · Round 4 & Round 4.1 Independent Evaluation Methodology

## 1. Purpose and Scope

Round 4 / 4.1 establishes an independent, deterministic, zero-budget evaluation harness for Approval Lens Mainnet RC (`v0.6.0-rc.1`, reference build `#9a806c86`, commit `f3e171a672e11f8e8fcc71f27922e7a48ec8c7e6`).

Approval Lens performs local-first static analysis of EVM wallet requests prior to wallet forwarding. It **does not** simulate full EVM execution and **cannot** guarantee that any transaction or signature is safe.

Frozen Round 4.0 outputs (`evaluation/round4/curated-cases.json`, `evaluation/round4/latest-evaluation.json`, and `docs/round4/ROUND_4_EVALUATION_REPORT.md`) are preserved byte-for-byte. Round 4.1 addresses every methodological finding from the independent review and writes separated artifacts (`evaluation/round4/curated-cases-r4_1.json`, `evaluation/round4/latest-evaluation-r4_1.json`, `docs/round4/ROUND_4_1_EVALUATION_REPORT.md`).

## 2. Clean-Room Pilot Reproduction Command

In a clean environment containing the repository files and the unpacked reference build `report-previews/round-4-9a806c86/`:

```bash
npm ci && \
npx playwright install chromium && \
(cd report-previews/round-4-9a806c86/chrome-mainnet && shasum -a 256 -c ../hashes/mainnet-9a806c86.sha256) && \
npm run agents:round4:check && \
npm run agents:round4:pilot
```

*(On Linux guests where `sha256sum` is standard instead of macOS `shasum -a 256`, substitute `sha256sum -c ../hashes/mainnet-9a806c86.sha256`.)*

## 3. Provenance, Web-Origin Evidence & Cohort Separation (Agent A · `r4_1-agent-a-curate.mjs`)

Every case in `curated-cases-r4_1.json` (schema `1.1.0`) explicitly records:

1. **`provenance`:**
   - `SYNTHETIC`: Generator-assembled test vectors inspired by real attack or DeFi patterns.
   - `RECONSTRUCTED`: Reconstructed from public post-mortem parameters without an individual verified on-chain `txHash`.
   - `HISTORICAL_VERIFIABLE_TX`: Publicly documented historical on-chain authorization transaction with verifiable `chainId`, `blockNumber`, `txHash`, target contract (`to`), and `input` calldata checkable in read-only mode, explicitly documenting `substitutedFields` (such as replacing `tx.from` with `TEST_ACCOUNT` to avoid storing victim EOAs) and `missingFields`.
   - `CAPTURED_ORIGINAL_REQUEST`: Reserved strictly for directly captured wallet requests with verified web origin.
2. **`webOriginEvidence`:** Explicitly separates whether web-origin evidence was captured (`hasEvidence: boolean`, `status: 'CAPTURED_ORIGIN' | 'PUBLIC_REPORT_MENTION_ONLY' | 'NONE'`).
3. **`sampleCohort`:**
   - `R4_0_REGRESSION` (40 cases: 34 evaluable + 6 excluded): Preserves all Round 4.0 cases with corrected provenance (`SYNTHETIC` vs `RECONSTRUCTED`) and confounder disclosures.
   - `R4_1_DECONFOUNDED_CONTROL` (4 cases): Separates the Arbitrum/Ethereum WETH network mismatch in `R4-PERMIT-04` and the expired deadline in `R4-PERMIT-06` into dedicated single-factor controls while preserving the originals.
   - `R4_1_VERIFIABLE_HISTORICAL` (5 cases): Five real pre-exploit on-chain authorization transactions from five distinct public incidents (`badger-2021`, `curve-2022`, `premint-2022`, `ledger-connect-kit-2023`, `lifi-2024`), never padded with synthetic examples.

## 4. True Blind Execution & Interactive Production Funnel (Agent B · `r4_1-agent-b-browser.mjs`)

1. **Opaque Shuffled Schedule:** Labels and expected fields are frozen (`frozenLabelsDigest`, `frozenAt`) prior to execution. Scheduled cases are shuffled and assigned opaque IDs (`BLIND-001`..`BLIND-NNN`). Agent B receives **only** `{ opaqueId, executionMode, walletRequest: { method, chainIdHex, params } }` and throws if any descriptive or label field is present.
2. **Execution Surface Separation:** Every observation explicitly records whether it ran on the compiled `#9a806c86` extension in Chromium (`COMPILED_BUILD_9a806c86_CHROMIUM`) or on `src/core/analyzer.ts` via Vite SSR (`SOURCE_ANALYZER_VITE_SSR`).
3. **Interactive Track 1 Pilot (`https://revoke.cash`):** Connects a keyless EIP-6963 read-only provider using a public Ethereum documentation dummy address (`0x7099...79C8`), clicks a real `Revoke` action in the official UI, correlates `review.html` with `origin` and `method`, clicks Block/Cancel, and measures live provider forwarding and RPC counters. Separate funnel stages (`visit`, `actionAttempted`, `requestObserved`, `reviewDisplayed`, `blockConfirmed`) are recorded individually.

## 5. 1-to-1 Bijection Gate, Per-Track Telemetry & Field Fidelity (Agent C · `r4_1-agent-c-evaluate.mjs`)

1. **1-to-1 Schedule Correspondence:** Agent C requires an exact 1-to-1 bijection with the frozen schedule for that run (including in `pilot`). Missing cases, duplicate IDs, unexpected IDs, failures, timeouts, or track/mode swaps mark `runComplete: false`, `autoApprovalBlocked: true`, and fail the CLI exit code.
2. **End-to-End Per-Track Telemetry:** Safety counters (`realSignatures`, `realBroadcasts`, `forwardedToWalletCount`, `extensionExternalQueryCount`, `providerRpcCount`) are measured per track (including Track 1 live production!) and summed into `totals`. Any unobserved counter is recorded as `'NOT_MEASURED'` rather than `0`, and any `forwardedToWalletCount > 0` or required `'NOT_MEASURED'` counter fails the pilot/evaluation gate.
3. **Three Distinct Analysis Dimensions:**
   - **Operation Type Recognition:** `decodedKind !== 'UNKNOWN_CALLDATA'`.
   - **Analyzer Confidence:** Build's own `DECODED_STATIC`, `PARTIAL_DECODE`, or `UNVERIFIED_CALL` classification, listing every `PARTIAL_DECODE` case explicitly.
   - **Field-Level Fidelity:** Exact comparison against Agent A's independent `expectedFields` (`chainId`, `assetAddress`, `assetSymbol`, `amountRaw`, `amountFormatted`, `isUnlimited`, `spenderOrAuthorized`, `declaredRecipient`, `deadlineOrExpiration`).
