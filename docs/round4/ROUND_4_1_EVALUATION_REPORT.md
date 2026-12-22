# Approval Lens · Round 4.1 Methodological Hardening & Independent Evaluation Report

> **Methodological notice:** Static analysis does **not** simulate full EVM state execution and cannot guarantee contract safety. Frozen Round 4.0 results (`evaluation/round4/latest-evaluation.json` and `docs/round4/ROUND_4_EVALUATION_REPORT.md`) remain preserved untouched. This report presents Round 4.1 execution results separately, distinguishing compiled-build vs source execution, operation-type recognition vs analyzer confidence vs field-level accuracy, and synthetic/reconstructed regressions vs verifiable on-chain historical transactions.

## 1. Run Integrity, Blind Schedule & Build Identity

| Check | Observed |
|---|---|
| Overall Run Gate | **PASSED** |
| 1-to-1 Schedule Bijection | `43/43` matched · issues: **0** · `autoApprovalBlocked=false` |
| Labels Frozen Before Execution | Frozen `2026-12-22T20:41:08.965Z` → Executed `2026-12-22T20:41:54.521Z` |
| Build Verified (17 SHA-256 files) | `#9a806c86` (`17/17`) · Popup `#9a806c86` |
| Extension External Lookups | RPC `OFF` · Sourcify/4byte `OFF` |
| Host Environment | `darwin` (headless Chromium) |

## 2. Per-Track Safety & Privacy Telemetry (`NOT_MEASURED` preserved where unobserved)

| Counter | Track 1 (Live Production) | Track 2A (Compiled `#9a806c86` Browser) | Track 2B (Source `analyzeRequest`) | Total Measured |
|---|---:|---:|---:|---:|
| `realSignatures` | 0 | 0 | 0 | **0** |
| `realBroadcasts` | 0 | 0 | 0 | **0** |
| `forwardedToWalletCount` | 0 | 0 | 0 | **0** |
| `extensionExternalQueryCount` | 0 | 0 | 0 | **0** |
| `providerRpcCount` | 0 | 0 | 0 | **0** |

## 3. Track 1 — Interactive Live Production Pilot (`https://revoke.cash`)

### `R41-LIVE-REVOKE-01` · Revoke.cash (`https://revoke.cash/`) — Status: `LIVE_REVIEW_INTERCEPTED_AND_BLOCKED`

| Funnel Stage | Reached | Observed Evidence |
|---|---|---|
| 1. Visit (`visit`) | **Yes** | HTTP `200` · `Loaded official https://revoke.cash/ homepage in disposable profile.` |
| 2. UI Action Attempt (`actionAttempted`) | **Yes** | `button[name="Revoke"] (1 of 15)` · `Clicked real Revoke button on https://revoke.cash/address/0x7099...79C8 (redacted)` |
| 3. Request Correlated (`requestObserved`) | **Yes** | Origin `https://revoke.cash/` · Method `eth_sendTransaction` |
| 4. Review Displayed (`reviewDisplayed`) | **Yes** | Verdict `UNDERSTOOD` · Kind `ERC20_APPROVE` · Confidence `DECODED_STATIC` |
| 5. Block Confirmed (`blockConfirmed`) | **Yes** | `Clicked "Block request", review closed=true, forwardedToWalletCount=0` |

## 4. Dataset Provenance & Web-Origin Evidence Summary

| Provenance Class | Total Curated | Evaluable | Excluded | Has Captured Web-Origin Evidence |
|---|---:|---:|---:|---:|
| `RECONSTRUCTED` | 10 | 4 | 6 | 0 |
| `SYNTHETIC` | 34 | 34 | 0 | 0 |
| `HISTORICAL_VERIFIABLE_TX` | 5 | 5 | 0 | 0 |

## 5. Track 2 Metrics Separated by Cohort & Execution Surface

### 5.1 Detection & Calibration by Cohort

| Metric | R4.0 Regressions (`34`) | R4.1 Deconfounded Controls (`4`) | **R4.1 Verifiable Historical Txs (`5`)** | All Evaluable (`43`) |
|---|---|---|---|---|
| Explicit danger detection (`HIGH_RISK` / `KNOWN_MALICIOUS`) | 22/22 | 2/2 | **4/4** | **28/28** |
| Dangerous rated `REVIEW_NEEDED` | 0/22 | 0/2 | 0/4 | 0/28 |
| Dangerous rated `UNANALYZED` | 0/22 | 0/2 | 0/4 | 0/28 |
| Dangerous rated `UNDERSTOOD` / `PERMISSION_NOTICE` | 0/22 | 0/2 | 0/4 | 0/28 |
| False positives on standard legitimate controls | 0/6 | 0/0 | 0/0 | 0/6 |
| Strong alerts on broad legitimate permissions | 2/6 | 2/2 | 1/1 | 5/9 |
| `PERMISSION_NOTICE` on broad legitimate permissions | 4/6 | 0/2 | 0/1 | 4/9 |

### 5.2 Execution Surface Separation (Compiled `#9a806c86` Build vs Source Analyzer)

| Surface | Executed Cases | Explicit Danger | Recognized Type | `DECODED_STATIC` | `PARTIAL_DECODE` | Applicable Fields Matched |
|---|---:|---|---|---|---|---|
| Compiled `#9a806c86` in Chromium (`BROWSER_ADAPTER`) | 40 | 26/26 | 40/40 | 35/40 | 5/40 | 259/260 (99.6%) |
| Source `src/core/analyzer.ts` via Vite SSR (`DECODER_ONLY`) | 3 | 2/2 | 3/3 | 3/3 | 0/3 | 23/23 (100%) |

### 5.3 Field-Level Fidelity (Across All Applicable Independent References)

- Overall applicable fields matched: **282/283** (99.6%)
- Cases with zero field mismatches: **42/43**

| Field | Matched / Applicable | Accuracy |
|---|---:|---:|
| `chainId` | 43/43 | 100% |
| `assetAddress` | 40/40 | 100% |
| `assetSymbol` | 32/32 | 100% |
| `amountRaw` | 34/35 | 97.1% |
| `amountFormatted` | 33/33 | 100% |
| `isUnlimited` | 43/43 | 100% |
| `spenderOrAuthorized` | 39/39 | 100% |
| `declaredRecipient` | 4/4 | 100% |
| `deadlineOrExpiration` | 14/14 | 100% |

### 5.4 Cases Classified as `PARTIAL_DECODE` by Analyzer Confidence

- `R4-LEGIT-03` (`R4_0_REGRESSION`, kind `PROTOCOL_CALL`, verdict `REVIEW_NEEDED`): unresolved = `Contract method or order structure is only partially inspected statically; internal state effects remain unverified.; On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.; Full EVM execution simulation was not performed.`
- `R4-NFT-04` (`R4_0_REGRESSION`, kind `SEAPORT_ORDER`, verdict `HIGH_RISK`): unresolved = `Contract method or order structure is only partially inspected statically; internal state effects remain unverified.; On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.; Full EVM execution simulation was not performed.`
- `R4-NFT-03` (`R4_0_REGRESSION`, kind `SEAPORT_ORDER`, verdict `HIGH_RISK`): unresolved = `Contract method or order structure is only partially inspected statically; internal state effects remain unverified.; On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.; Full EVM execution simulation was not performed.`
- `R4-LEGIT-06` (`R4_0_REGRESSION`, kind `PROTOCOL_CALL`, verdict `REVIEW_NEEDED`): unresolved = `Contract method or order structure is only partially inspected statically; internal state effects remain unverified.; On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.; Full EVM execution simulation was not performed.`
- `R4-LEGIT-05` (`R4_0_REGRESSION`, kind `COW_ORDER`, verdict `REVIEW_NEEDED`): unresolved = `Contract method or order structure is only partially inspected statically; internal state effects remain unverified.; On-chain RPC checks disabled: live allowance, spender bytecode, and proxy slots were not queried.; Full EVM execution simulation was not performed.`

### 5.5 New Verifiable Historical On-Chain Authorization Cohort (`R4_1_VERIFIABLE_HISTORICAL`)

| Case ID | Incident | Block | Tx Hash | Verdict | Confidence | Alerts |
|---|---|---:|---|---|---|---|
| `R41-HIST-01` | `badger-2021` | `13723163` | `0xbd95da7c606b08fafb98f0e94022bc2b4843b6d8898159d041bc616c924b912e` | **HIGH_RISK** | `DECODED_STATIC` | `UNLIMITED_ERC20_APPROVAL` |
| `R41-HIST-02` | `curve-2022` | `15309722` | `0x13f39959a34403267d3ad54ec1a4eca929b08b9b67376635fc9974c38651d2c9` | **HIGH_RISK** | `DECODED_STATIC` | `UNLIMITED_ERC20_APPROVAL, KNOWN_CONTRACT_LABEL` |
| `R41-HIST-05` | `lifi-2024` | `20318420` | `0x4ca98a0f16ba332720062e1f72d380abaccaedcff57209f56d200c712c4dc97d` | **HIGH_RISK** | `DECODED_STATIC` | `UNLIMITED_ERC20_APPROVAL, KNOWN_CONTRACT_LABEL` |
| `R41-HIST-04` | `ledger-connect-kit-2023` | `18783842` | `0x5092279c34a70902377aed0ea9646a555eafac9c1534f74a77847c03957e8855` | **HIGH_RISK** | `DECODED_STATIC` | `UNLIMITED_ERC20_APPROVAL, KNOWN_CONTRACT_LABEL` |
| `R41-HIST-03` | `premint-2022` | `15158828` | `0xc06cf8298b5a2aac63b3f759cdd1790bf34eea69cf19e22acc72d98f4dffd684` | **HIGH_RISK** | `DECODED_STATIC` | `NFT_APPROVAL_FOR_ALL` |

### 5.6 Deconfounded Controls for `R4-PERMIT-04` and `R4-PERMIT-06` (`R4_1_DECONFOUNDED_CONTROL`)

| Case ID | Surface | Isolated Factor | Verdict | Alerts |
|---|---|---|---|---|
| `R41-CTRL-PERMIT04-CROSSCHAIN-KNOWN` | `COMPILED_BUILD_9a806c86_CHROMIUM` | Isolates cross-chain WETH address mismatch on Arbitrum One when spender is recognized. | **HIGH_RISK** | `PERMIT2_UNLIMITED, KNOWN_CONTRACT_CHAIN_MISMATCH, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL` |
| `R41-CTRL-PERMIT04-SAMECHAIN-UNKNOWN` | `COMPILED_BUILD_9a806c86_CHROMIUM` | Isolates unverified spender on Arbitrum One without cross-chain token address mismatch. | **HIGH_RISK** | `PERMIT2_UNLIMITED, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL` |
| `R41-CTRL-PERMIT06-EXPIRED-KNOWN` | `COMPILED_BUILD_9a806c86_CHROMIUM` | Isolates expired timestamp (2024-07-06) when spender is recognized. | **HIGH_RISK** | `PERMIT2_UNLIMITED, PERMISSION_ALREADY_EXPIRED, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL` |
| `R41-CTRL-PERMIT06-ACTIVE-UNKNOWN` | `SOURCE_ANALYZER_VITE_SSR` | Isolates unverified spender in DECODER_ONLY with active non-expired timestamp. | **HIGH_RISK** | `PERMIT2_UNLIMITED, KNOWN_CONTRACT_LABEL, KNOWN_CONTRACT_LABEL` |

## 6. Remaining Limitations & VM Readiness Hypothesis

- Only 5 real historical on-chain authorization transactions from distinct incidents (`R4_1_VERIFIABLE_HISTORICAL`) are included; synthetic/reconstructed regression fixtures demonstrate rule firing on targeted vectors, **not** true real-world attack recall.
- On-chain transaction records do not preserve the original phishing/hijacked web origin (`hasWebOriginEvidence=false` across all historical replays).
- On macOS headless Chromium, the interactive `https://revoke.cash` pilot reached all 5 stages (visit → keyless EIP-6963 connection & `Revoke` click → correlated `eth_sendTransaction` from `https://revoke.cash` → `review.html` displayed `UNDERSTOOD` → blocked with `0` forwarded requests).
- **Hypothesis to test next on the disposable Windows 10 Linux VM (`--headed`):** verify that the visible window focus/z-order, extension service-worker wake-up, and interactive user block flow behave identically inside an unprivileged Linux graphical desktop session isolated from the host network, and evaluate the remaining multi-step UI hypotheses (CoW Swap form vs Permit, Arbitrum V4 route, and bridge destination quote vs delivery).
