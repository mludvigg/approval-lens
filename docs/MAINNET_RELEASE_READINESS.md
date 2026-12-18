# Approval Lens `v0.6.0-rc.1` — Mainnet Release Readiness Assessment

**December 18, 2026 · Local review only**
`feat/mainnet-rc` · build `#48cd1b57` · 262,339-byte ZIP · SHA-256 `0069b2ba9f6e736cea44f659a750a158cf441e0ce1b88b6204f9226614ec7d5e`

Typecheck, 114 unit tests, 64 historical verdicts, 22 calibration cases and 28 browser tests passed. All three build targets compiled. The production dependency audit reported zero known vulnerabilities. Packaging reproduced the same ZIP twice and the fresh-profile verifier passed. Frozen `main` and `v0.5.0-rc.1` remain at `53097c4`.

The [founder report](../FOUNDER_FINE_TUNING_REPORT.md) records Test 10 separately. See the [founder checklist](../FOUNDER_ACCEPTANCE_CHECKLIST.md) and [current release blockers](../KNOWN_LIMITATIONS.md), including review of multi-token Permit2 summaries. No publication or distribution.

The sections below retain the previous candidate's engineering record. The current [architecture](ARCHITECTURE.md) and [calibration results](CALIBRATION_BENCHMARK.md) supersede earlier descriptions of allowance deadlines, static route coverage and permission notices.

---

## 1. Investigation & Resolution of Founder Sepolia Testing Findings

Every issue observed during personal Sepolia testing was investigated in source code before editing:

| Reported Observation | Root Cause Found | Verification & Resolution Implemented |
|---|---|---|
| **1. Native ETH transfer displayed `0 ETH`** | **Formatting truncation bug + uppercase `0X` handling:** In `src/core/format.ts`, `addThousandsSeparators()` sliced fractional units at 6 digits (`fracPart.slice(0, 6)`), causing any real non-zero transfer `< 0.000001 ETH` (e.g., `100,000,000,000 wei` = `0.0000001 ETH`) to round down and render as `"0 ETH"`. `parseHexBigInt` also rejected uppercase `0X` prefixes. | Preserved significant non-zero fractional decimals up to 18 digits cleanly in `format.ts` (`0.0000001 ETH` renders accurately, while genuine `0` stays `0 ETH`), normalized `0x`/`0X`/numeric `value` parsing, and used chain-aware native symbols (`POL` on Polygon `137`, `ETH` on Ethereum/L2s). Verified in `tests/mainnet-migration.test.ts` & `verify:mainnet`. |
| **2. `0x60806040...` initcode treated as unknown function selector** | `decodeTransaction()` unconditionally passed calldata into `decodeCalldata()`, extracting the first 4 bytes of Solidity creation bytecode (`0x60806040`) as `selector` whenever `tx.to` was omitted. | Added dedicated `CONTRACT_DEPLOYMENT` handling (`!tx.to` + non-empty hex bytecode): surfaces bytecode length, emits `CONTRACT_DEPLOYMENT` (`MEDIUM` warning noting constructor bytecode is not audited statically), omits fake `selector`, and skips Sourcify/4byte lookup. |
| **3. Unknown interaction showed zero address (`0x0000…0000`)** | **Confirmed payload origin (not synthesized by Approval Lens):** Grep & source audit proved Approval Lens never substitutes `0x0000…0000` (`shortAddr(undefined)` returns `'unknown'`). Zero addresses only appeared when present in the original `tx.to` / RPC field. | Added `ZERO_ADDRESS_INTERACTION` rule in `analyzer.ts` (`CRITICAL` on value/token burns, `HIGH` on explicit `tx.to === 0x0000…0000`), explicitly clarifying the zero address came from the request payload itself (excluding Seaport native-token `0x000…000` sentinels). |
| **4. Recipient and target contract rows were redundant** | `decodeTransaction` set both `targetContract` and `recipient` to `tx.to` on native transfers, and `review/main.tsx` rendered both rows identically (`Recipient: 0x061b…C3aD` + `Target contract: 0x061b…C3aD`). | Added `sameCounterpartyAndContract` / `sameNativeTargetAndRecipient` deduplication in `review/main.tsx` so identical address rows are collapsed cleanly without losing contract labels on token/protocol calls. |
| **5. Gas costs & unavailable fee estimates uncommunicated** | Gas limit (`gas`), `maxFeePerGas`, `maxPriorityFeePerGas`, and `gasPrice` were ignored, giving no indication when fees were omitted (`wallet_estimated`) or maliciously inflated. | Added `extractTxGasEstimate` (`dapp_supplied` max cap calculation vs explicit `"Estimated by wallet"` disclosure) in `calldata.ts` + UI rows in `review/main.tsx`, plus `EXCESSIVE_GAS_FEE` (`HIGH`) detection on abusive gas fee caps (`>= 0.05` native or `>= 500 gwei`). |

### MetaMask Connect / `CAIP-348` Acceptance Finding Resolved (`app.uniswap.org` Arbitrum Swap)
- **Root Cause Confirmed:** Manual acceptance testing on official `app.uniswap.org` (Arbitrum One `USDC -> ETH`) revealed MetaMask opening directly with `"Includes 3 transactions"` and `"Switching to Smart account"` (`< 1 of 2 >`) while Approval Lens showed `0` reviewed requests. Inspection of MetaMask `v13.60.0.0` (`caip294:wallet_announce` / `caip-348`) and Uniswap's `@wagmi/connectors` (`metaMaskSDK`) + `@metamask/connect-evm` / `@metamask/connect-multichain` client confirmed that Uniswap deduplicates its MetaMask wallet option onto the SDK multichain connector rather than `window.ethereum` / `EIP-6963`, sending `wallet_invokeMethod` (`{ scope: 'eip155:42161', request: { method: 'wallet_sendCalls', params: [...] } }`) over `chrome.runtime.connect(metamaskExtensionId)` (`caip-348`) or `window.postMessage` (`metamask-contentscript` / `metamask-multichain-provider`).
- **Fix & Regression Coverage:** Added [src/inpage/multichainTransport.ts](../src/inpage/multichainTransport.ts) and transport hooks in [src/inpage/index.ts](../src/inpage/index.ts) covering `chrome.runtime.connect`, `chrome.runtime.sendMessage`, and `window.postMessage` (`metamask-multichain-provider` and unapproved `metamask-provider` frames), propagating `batchChainIdHex` into `decodeWalletSendCalls` sub-actions, gating pre-approved `wrapProvider` forwards with single-use `canonicalJson` credits, and verifying against both Playwright CI (`tests/multichain-transport.test.ts`, `e2e/mainnet.spec.ts`) and co-loaded real MetaMask `v13.60.0.0`.
- **Wallet-Internal Boundary:** Approval Lens intercepts the dApp's `wallet_sendCalls` batch *before* MetaMask receives it; MetaMask's internal **EIP-7702 `"Switching to Smart account"`** upgrade handling or paired internal confirmation UI (`< 1 of 2 >`) occurs inside MetaMask's own extension pipeline after handoff and cannot be separately intercepted at the page boundary.

---

## 2. Production Security & Mainnet Architecture Evaluation

- **Principled Mainnet Network & Signature Policy (`src/core/networkPolicy.ts`, `src/core/networks.ts`):**
  - Replaced Sepolia-only blocking (`--beta`) with a Mainnet policy module (`--mainnet`) without weakening session lifecycle, `isPrivilegedExtensionPageSender` page binding, private `MessageChannel` isolation, `PopupStormLimiter`, or fail-closed account/network switch cancellation.
  - Flags `UNVERIFIED_NETWORK` (`MEDIUM`) on unlisted chains, `TX_CHAIN_MISMATCH` (`HIGH`), `EIP712_MISSING_CHAIN_ID` (`HIGH`) on asset/order typed-data schemas missing `domain.chainId`, and **`SIWE_DOMAIN_MISMATCH`** (`HIGH`) when `personal_sign` EIP-4361 login claims a domain different from Chrome's verified `sender.origin`.
  - Distinguishes cleanup revocations (`approve(_, 0)`, `setApprovalForAll(_, false)` on Revoke.cash) from malicious approvals (`REVOKING_FLAGGED_SPENDER` `INFO` instead of false `KNOWN_MALICIOUS`).
- **Explicit Supported Matrix:** [SUPPORTED_NETWORKS_AND_PROTOCOLS.md](./SUPPORTED_NETWORKS_AND_PROTOCOLS.md) documents exact Mainnet, Base, Arbitrum, OP Mainnet, Polygon (`POL`), and Sepolia coverage (`Uniswap`, `Aave v3`, `Lido`, `CoW Protocol`, `Revoke.cash`, `OP`/`Base`/`Arbitrum`/`Across v3` bridges) without overclaiming unlisted chains or arbitrary custom ABIs.

---

## 3. Explicit Architectural Gaps, Limitations & Release Blockers

The following limitations and gates **must remain visible** rather than hidden behind passing offline tests:

### Pre-Distribution Blockers & Required Human Acceptance
1. **Live Mainnet Wallet & Real-dApp Re-Validation After CAIP-348 Fix:** By strict project constraints, no live Mainnet transactions were signed or broadcast and no funded wallets were accessed during verification. Re-running controlled founder acceptance on **Uniswap (Arbitrum swap), Aave, Lido, CoW Swap, Revoke.cash, and bridge** frontends against the updated `v0.6.0-rc.1` ZIP (`8c785c84...`) plus an independent security review remain mandatory before external release.
2. **Wallet Matrix Scope:** `EIP-1193`, `EIP-6963`, and `CAIP-348` / MetaMask Connect multichain transports were verified with `v0.6.0-rc.1` alongside unpacked MetaMask (`v13.60.0.0`) using an unfunded ephemeral profile. Rabby, Coinbase Wallet, and Rainbow have not undergone dedicated real-extension co-loading runs.

### Structural Architectural Limitations
1. **No Full EVM Execution Simulation / Trace Diffing:** Approval Lens performs static ABI/schema decoding, local reputation matching, and opt-in read-only RPC/Sourcify checks. It **cannot** predict arbitrary internal state mutations, oracle manipulation, sandwich slippage, or custom contract backdoors (`UNDERSTOOD` never means `"100% Safe"`).
2. **Shared `MAIN`-World Provider & Wallet-Internal Boundary:** `inpage.js` captures intrinsics, pairs a private `MessageChannel`, and wraps `EIP-1193`, `EIP-6963`, `chrome.runtime.connect`/`sendMessage` (`CAIP-348`), and `metamask-contentscript` `window.postMessage` streams at `document_start`. However, an unrelated proprietary transport or **wallet-internal** extension operations initiated inside the wallet's own UI (such as MetaMask's internal EIP-7702 `"Switching to Smart account"` upgrade confirmation attached during atomic `wallet_sendCalls` processing) fall outside dApp-to-provider interception (though the wallet extension itself still prompts).
3. **Static Offline Phishing Intelligence Freshness:** `reputation.json` (`2026.12.15-mainnet-v1`) and `community-domains.json` (`2,500` entries synced `2026-11-24`) are build-time static snapshots (`0` background auto-updates for privacy). Zero-day domains/addresses rely on structural risk heuristics rather than blocklists until the next release/sync.
4. **Protocol Decode Depth:** Complex multi-step router commands inside `UniversalRouter.execute(bytes commands, ...)` display command count and deadline locally; full inner swap path decoding still depends on contract simulation or opt-in inspection.

---

## 4. Historical verification results (`v0.6.0-rc.1` Mainnet RC — Build `#2fea2970`)

Run after financial-centerpiece hierarchy refinements (`VALUE SENT TO CONTRACT` focal numeric layout + muted output context, moving Solidity function signatures into `Transaction details +`, separating `Contract`/`Address`/`Reputation`/`Permissions`, and matching full-width `Technical evidence +`), risk communication clarity refinements (`countSecurityThreatFindings`, qualified plain-language verdict headlines, and explicit partial-analysis conclusions across `EN`/`PT-BR`/`ES`), canonical Universal Router sync, `Commands.sol` static decoding, `REVIEW_NEEDED` neutral CTA alignment, Progressive Disclosure (`Transaction details +`), `UNCONFIRMED_PARTIAL` exposure disclosure, and gas-limit vs. fee-cap distinction:
- **Frozen Sepolia RC Integrity (`release/SHA256SUMS.txt`):** `approval-lens-v0.5.0-rc.1.zip: OK`
- **TypeScript (`npm run typecheck`):** Passed (`0` errors)
- **Vitest (`npm test`):** **99/99 passed** across `10` test files (including `tests/calibration.test.ts`, `tests/mainnet-migration.test.ts`, and `tests/multichain-transport.test.ts`)
- **64-Fixture Baseline Benchmark (`npm run benchmark`):** **64/64 exact verdict matches** (`0/32` silent misses, `0/26` benign false alarms)
- **4-Strata Calibration Benchmark (`npm run benchmark:calibration`):** **18/18 passed** (`4/4` legitimate broad-permission DeFi `PERMISSION_NOTICE`, `0/5` dangerous misses)
- **Production Dependencies (`npm audit --omit=dev`):** **`0` vulnerabilities**
- **Triple-Target Builds (`npm run build`):** Built `--dev` (`dist/`), `--beta` (`dist-beta/`), and `--mainnet` (`dist-mainnet/`, build `#2fea2970`) cleanly
- **Playwright MV3 E2E (`npm run test:e2e`):** **22/22 passed** (`7/7` `beta.spec.ts` + `9/9` `extension.spec.ts` + `6/6` `mainnet.spec.ts`, including Arbitrum Uniswap `PERMISSION_NOTICE` & Ethereum `UniversalRouter v2.1.2` `ETH -> USDC` Financial Centerpiece, Progressive Disclosure & Risk Communication)
- **Account-Context Investigation Note (`app.uniswap.org` Arbitrum Screenshot):** Confirmed `app.uniswap.org` submitted `wallet_sendCalls` with a sender different from the account visible in MetaMask’s paused Home view. Added `SIGNER_CONTEXT_MISMATCH` (`MEDIUM`) and CAIP-25 scope-account change interrupts (`src/inpage/index.ts`) for any genuine signer/account conflict.
- **Deterministic Packaging & Fresh-Profile Verification (`npm run verify:mainnet`):** **Passed** (`release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip`, `249,588` bytes, `16` audited files, build `#2fea2970`, `SHA-256: 62180b6e33de92b744f13f4686dca1d05f85fd4cd636bd88a57762cf1a5b93e8`, `permissions: ["storage"]`)
  - **Manifest Permissions / CSP:** `["storage"]` only (`0` `host_permissions`), `script-src 'self'; object-src 'none'; base-uri 'none';`
