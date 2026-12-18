# Changelog

All notable changes to **Approval Lens** are documented in this file.

## [0.6.0-rc.1] — 2026-12-18 · Local founder candidate `#48cd1b57`

- Separated permit submission deadlines, ERC-20 allowance duration and Permit2 single-use authority. Added independently bound current allowance data and token proxy attribution.
- Kept CoW unlimited permits high and disqualified partial execution from neutral notices. Added canonical Ethereum stETH staking, Arbitrum v2.1.2 Across deposit parsing, destination-chain metadata and localized operation details.
- Extended four-strata calibration and browser checks. Added `verify:sepolia-cancel` for a newly created disposable wallet. The historical runner includes a broadcast step and is unsuitable for this round.
- See [founder acceptance](FOUNDER_FINE_TUNING_REPORT.md) before considering any release.

## [0.6.0-rc.1] — 2026-12-18 (Mainnet Release Candidate · Build `#2fea2970`)

### Financial Centerpiece & First-Time User Clarity (`v0.6.0-rc.1` · Build `#2fea2970`)
- **Numeric Focal Hierarchy & Honest Output Context (`src/core/format.ts`, `src/core/i18n.ts`, `src/ui/review/main.tsx`, `src/ui/styles.css`):** Separated `FocalMeasureInfo.primaryValue` (`VALUE SENT TO CONTRACT`: large tabular `0.000822 ETH`) from secondary context (`→ min 29.5 USDC` when statically decoded, `Output unverified` when unverified — never inventing USD equivalents offline), fixed `resolveFocalMeasure` native value attribution for partially decoded `UniversalRouter` `V4_SWAP` calls carrying `msg.value`, simplified unknown-output swap titles to `"Swap via Uniswap"`, split named contracts into `Contract` + `Address` + local-registry `Reputation`, moved `Solidity function` signatures into `Transaction details +`, and matched `Technical evidence +` as a full-width drawer above a quiet `Local only · No EVM simulation` line.

### Plain-Language Risk Communication (`v0.6.0-rc.1` · Build `#35d76f5a`)
- **Qualified Conclusions & Non-Alarmist Framing (`src/core/i18n.ts`, `src/core/format.ts`, `src/ui/review/main.tsx`):** Replaced raw `"N warnings detected · Review carefully"` verdict headers with clear, non-technical conclusions across `EN`, `PT-BR`, and `ES`, excluded routine metadata and decoding limitations (`PARTIAL_PROTOCOL_DECODE`, `PAYABLE_CONTRACT_VALUE`, `INFO`) from threat counts (`countSecurityThreatFindings`), explicitly communicated `"No high-risk indicators detected in the analyzed portions"` alongside `"Partial analysis — some internal commands remain unverified..."` for verified partial Universal Router swaps without ever calling any request `"Safe"`, and guarded `UNANALYZED`, `CONTRACT_DEPLOYMENT`, `FOURBYTE_UNVERIFIED_GUESS`, anomaly findings, and `KNOWN_MALICIOUS` / `HIGH_RISK` prompts against misleading reassurance.

### Progressive Disclosure & 3-Second Visual Hierarchy (`v0.6.0-rc.1` · Build `#d853e809`)
- **Intent-First Review & Non-Repetitive Copy (`src/core/i18n.ts`, `src/core/format.ts`, `src/ui/review/main.tsx`):** Preserved `<OpticalCrestWordmark />`, elevated verified protocol counterparties directly on swaps, replaced technical headers with decoded swap/approval intents (`Swap ETH for USDC`, `Approve USDC & swap` across `EN`/`PT-BR`/`ES` when backed by decoded tokens), cut redundant amount-repeating prose via `buildCompactReviewLead`, and clearly distinguished persistent ERC-20 (`until revoked`) from time-bounded Permit2 (`expires …`) in the primary card.
- **Expandable `Transaction details +` Drawer (`src/ui/review/main.tsx`, `src/ui/styles.css`):** Grouped secondary metadata (`Gas limit` / `Max gas fee cap`, non-expired deadlines, `Operation sequence`, decoded Sourcify/4byte params, and routine `INFO`/`PARTIAL_PROTOCOL_DECODE`/`PAYABLE_CONTRACT_VALUE` cards) into a CSS-grid (`0fr -> 1fr`, `prefers-reduced-motion` safe) collapsible section separate from forensic `Technical evidence`, while keeping ALL `CRITICAL`/`HIGH` findings, anomaly uncertainty alerts, and mandatory `CRITICAL` ack locks visible inline.

### Canonical Protocol Registry, Local Command Decoding & Honest Decision UX (`v0.6.0-rc.1` · Build `#adb0e5f2`)
- **Multi-Chain Universal Router Sync (`src/data/reputation.json` `2026.12.17-mainnet-v3`):** Scoped `0x3fc9…7fad` (`UniversalRouter v1.2`) strictly to Mainnet (`1`), Base (`8453`), and Sepolia (`11155111`) per official `Uniswap/universal-router` deployment manifests, and added verified `V1_2`, `V2`, `V2_1_1`, and `V2_1_2` addresses across Mainnet (including `0x23617e59A5925b2A4Bf75d73ff6711cD0b29De85`, Sourcify `#51203261`), Arbitrum One, Base, OP Mainnet, Polygon PoS, and Sepolia.
- **Local Universal Router `Commands.sol` Decoder (`src/core/decoders/universalRouter.ts`, `src/core/decoders/calldata.ts`):** Added local opcode decoding (`V3_SWAP_EXACT_IN/OUT`, `V2_SWAP_EXACT_IN/OUT`, `WRAP_ETH`, `UNWRAP_WETH`, `SWEEP`, `TRANSFER`, `PERMIT2_TRANSFER_FROM`, `PERMIT2_PERMIT`, `PERMIT2_PERMIT_BATCH`, and partial `V4_SWAP`) surfacing declared minimum outputs, input ETH/token details, third-party output hijacks (`THIRD_PARTY_RECIPIENT`), and nested Permit2 permits while keeping unsupported commands and unsimulated execution explicitly disclosed.
- **Decision Recommendation & Exposure/Gas Honesty (`src/ui/review/main.tsx`, `src/core/calibration.ts`, `src/core/i18n.ts`):** Reserved crimson `"Block request (Recommended)"` for `KNOWN_MALICIOUS`, `HIGH_RISK`, `CRITICAL`, and policy-blocked requests (fixing `REVIEW_NEEDED` and `PERMISSION_NOTICE` neutral controls); added `UNCONFIRMED_PARTIAL` exposure state so partially decoded calls never claim `"No ongoing allowance"`; and distinguished `Gas limit` (`gasLimit` units) from monetary `Max gas fee cap`.

### Risk Calibration & Alert-Fatigue Prevention (`v0.6.0-rc.1` · Build `#7e653b07`)
- **Three-Dimensional Assessment Model (`src/core/calibration.ts`, `src/core/analyzer.ts`, `src/core/types.ts`):** Separated counterparty reputation (`KNOWN_MALICIOUS` / `RECOGNIZED_PROTOCOL_ROLE` / `UNVERIFIED_EXTERNAL`), permission exposure (persistent ERC-20 `until revoked` vs. time-bounded Permit2 `expiration`), and analysis confidence (`DECODED_STATIC` / `PARTIAL_DECODE` / `UNVERIFIED_CALL`, always `simulationPerformed: false`).
- **Contextual `PERMISSION_NOTICE` Verdict & Neutral UI (`src/ui/review/main.tsx`, `src/ui/brand.tsx`, `src/ui/styles.css`):** Introduced a calm informational `PERMISSION_NOTICE` (`AVISO DE PERMISSÃO` / `AVISO DE PERMISO`) presentation with balanced neutral buttons (`Cancel / Block` + `Proceed to wallet`) strictly gated by chain-scoped verified protocol spender roles while preserving all original exposure findings (`UNLIMITED_ERC20_APPROVAL`, `MULTICALL_HIDDEN_UNLIMITED_APPROVAL`, `PERMIT2_*`) and `CRITICAL` security locks.
- **Verified Contract Roles & Arbitrum Router v2.1.2 (`src/core/reputation.ts`, `src/data/reputation.json`):** Added explicit `role` and `verifiedSource` metadata across local contracts (`reputation.json` `2026.12.17-mainnet-v2`), added Sourcify-verified **Uniswap Universal Router v2.1.2** on Arbitrum One (`0x2d01411773c8C24805306E89A41F7855C3c4Fe65`), localized nested batch operations (`localizeActionSummary` across `EN`, `PT-BR`, `ES`), flagged `PARTIAL_PROTOCOL_DECODE` on `UniversalRouter.execute` commands/inputs, and removed false-concealment wording on transparent batches.
- **Account-Context Monitoring & Separate Calibration Benchmark:** Added `SIGNER_CONTEXT_MISMATCH` (`MEDIUM`) and CAIP-25 per-scope account-change interruption (`src/inpage/index.ts`), plus a separate 16-fixture 4-strata calibration benchmark (`npm run benchmark:calibration`, `docs/CALIBRATION_BENCHMARK.md`) while keeping the 64-fixture historical security baseline (`64/64`) unchanged.

### Provider & Multichain SDK Interception (`v0.6.0-rc.1`)
- **CAIP-348 / MetaMask Connect SDK Interception (`src/inpage/multichainTransport.ts`, `src/inpage/index.ts`):** Added interception for `wallet_invokeMethod` (`wallet_sendCalls`, `eth_sendTransaction`, `eth_signTypedData*`, `personal_sign`, and `wallet_signAuthorization`) over `chrome.runtime.connect` (`caip-348`), `chrome.runtime.sendMessage`, and `window.postMessage` (`metamask-multichain-provider` and unapproved `metamask-provider` frames), closing a bypass observed on official Uniswap (Arbitrum One) where `@wagmi/connectors` + `@metamask/connect-evm` bypassed `window.ethereum` and `EIP-6963`. Also propagated `wallet_sendCalls` `chainId` (`batchChainIdHex`) into decoded sub-actions.

### Preserved Sepolia Baseline & Build Architecture
- Preserved frozen `v0.5.0-rc.1` Sepolia Closed Beta on `main` (`53097c4`, tag `v0.5.0-rc.1`) and in `release/` (`SHA-256: eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`).
- Added `--mainnet` build target (`npm run build:mainnet` -> `dist-mainnet/`) and reproducible Mainnet packaging (`npm run package:mainnet` / `npm run verify:mainnet` -> `release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip`).

### Mainnet Networks, Protocol Decoding & Policy
- **Supported EVM Network Matrix (`src/core/networks.ts`):** Formalized chain metadata, native currencies, public HTTPS RPC defaults, and Sourcify support for **Ethereum Mainnet (`1`, `ETH`)**, **Base (`8453`, `ETH`)**, **Arbitrum One (`42161`, `ETH`)**, **OP Mainnet (`10`, `ETH`)**, **Polygon PoS (`137`, `POL`)**, and **Sepolia (`11155111`, `ETH`)**; added explicit `UNVERIFIED_NETWORK` disclosure on unlisted chain IDs.
- **Mainnet & L2 Protocol Coverage (`src/data/reputation.json`, `src/core/decoders/calldata.ts`):** Added chain-scoped tokens (`USDC`, `WETH`, `WPOL`) and routers/pools for **Uniswap** (`UniversalRouter`, `SwapRouter02`, `WETH`), **Aave v3** (`supply`, `withdraw`, `borrow`, `repay`, `depositETH`, `withdrawETH`), **Lido** (`wstETH`, `WithdrawalQueue`, proxy + Sourcify `stETH.submit`), **CoW Protocol**, **Revoke.cash**, and canonical bridges (**OP Mainnet**, **Base**, **Arbitrum**, **Across v3**), with `THIRD_PARTY_RECIPIENT` alerts when outputs route away from the active wallet.
- **Mainnet Security & Signature Policy (`src/core/networkPolicy.ts`, `src/core/decoders/messages.ts`):** Added `TX_CHAIN_MISMATCH`, `EIP712_MISSING_CHAIN_ID`, `SIWE_DOMAIN_MISMATCH` (`EIP-4361` domain vs. Chrome `sender.origin`), `EXCESSIVE_GAS_FEE` gas-drain protection, and `REVOKING_FLAGGED_SPENDER` (`INFO` instead of false `KNOWN_MALICIOUS` when revoking permissions to `0` on Revoke.cash).
- **Mainnet Product Onboarding & Optical Precision UI:** Adapted first-run onboarding and control center copy (`EN` / `PT-BR` / `ES`) for Mainnet & L2 usage, server-side onboarding gate enforcement before `ALLOW`, and dynamic native currency labels (`POL`, `ETH`) while preserving Warm Oat Daytime, Nocturne, `Optical O`, and the `APPROVAL LENS` wordmark.

### Sepolia Testing Issue Fixes Verified in `v0.6.0-rc.1`
- **Tiny Non-Zero Native Transfer Precision (`src/core/format.ts`):** Fixed 6-decimal truncation so non-zero transfers below `0.000001 ETH`/`POL` (e.g. `0.0000001 ETH`) no longer round down to `0 ETH`.
- **Smart Contract Creation Detection (`src/core/decoders/calldata.ts`):** Distinguished omitted-`to` creation initcode (`0x60806040...`) as `CONTRACT_DEPLOYMENT` (`CREATE`, bytecode size reported, Sourcify/4byte selector lookup skipped) instead of an unknown function selector.
- **Explicit Zero-Address Attribution (`src/core/analyzer.ts`):** Confirmed Approval Lens never substitutes `0x0000…0000` via fallback and added `ZERO_ADDRESS_INTERACTION` to flag explicit zero-address payloads as burn/misconfiguration risks.
- **Eliminated Duplicate Target Rows & Disclosed Gas Estimates (`src/ui/review/main.tsx`):** Removed redundant `Target contract` rows when identical to `Recipient` (`NATIVE_TRANSFER`) and surfaced dApp-supplied max gas fee caps alongside honest `"Estimated by wallet"` status when gas fields are omitted.

## [0.5.0-rc.1] — 2026-12-15 (Sepolia Closed Beta Release Candidate)

### Security & Restricted-Beta Enforcement
- **Separated Development & Restricted-Beta Builds:** Added explicit `--dev` (`dist/`) and `--beta` (`dist-beta/`) build targets (`npm run build:dev`, `npm run build:beta`) so the Closed Beta candidate enforces strict Sepolia-only network boundaries while preserving general development and offline benchmark testing.
- **Method-Level Sepolia Network Policy (`chainId: 11155111`):** Enforced `withinSepoliaPolicy` across `eth_sendTransaction`, `wallet_sendCalls`, `eth_signAuthorization` / `wallet_signAuthorization`, and `eth_signTypedData*` (requiring `EIP712Domain` `chainId` binding), automatically blocking non-Sepolia wallets, cross-chain Mainnet signatures, wildcard `EIP-7702` (`chainId: 0`), and unbound raw `personal_sign` / `eth_sign` requests before optional external enrichment, backed by server-side `PendingSessionStore` policy locks and non-overridable UI (`Proceed to wallet` suppressed).
- **Private `MessageChannel` Inpage Bridge:** Replaced runtime `window.postMessage` traffic between `MAIN` and `ISOLATED` worlds with a private `MessagePort` pair bootstrapped at `document_start` using a one-time 256-bit CSPRNG token, preventing MAIN-world `ALLOW` spoofing and `requestId` eavesdropping.
- **Privileged Extension-Page Authorization:** Restricted `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `ACKNOWLEDGE_BETA`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` strictly to verified top-frame `chrome-extension://<id>` `/popup.html` and `/review.html?id=<requestId>` senders, rejecting content-script web renderers.
- **Uniform 5-Minute Lifecycle & MV3 Service-Worker Recovery:** Unified `INSPECTION_TTL_MS` (`300,000 ms`) across inpage, content, background, and `chrome.storage.session` recovery so worker termination mid-review recovers active reviews cleanly and fails closed on expiration.
- **Wallet Context Change Invalidation:** Added live `accountsChanged`, `chainChanged`, and `disconnect` listeners to cancel open reviews (`4001`, `0` wallet calls) with an explicit interrupted alert, plus a pre-handoff `eth_chainId` + `eth_accounts` recheck after `ALLOW` to block silent account or network changes.
- **Legacy Provider & Popup-Storm Hardening:** Closed 1-arg `provider.send(payload)` and JSON-RPC batch array signing bypasses, added `EIP-7702` (`type: 0x04` / `authorizationList`) critical delegation detection, enforced synchronous `PopupStormLimiter` (`1` concurrent review/origin, `3` global), and hardened custom RPC URL validation (`https://` only, private/loopback/metadata IP rejection, `512 KB` response caps, pinned local token decimals/symbols).

### UI, Accessibility & Privacy
- **Optical Precision Visual System (`DESIGN.md`):** Shipped **Warm Oat Daytime** (default) and **Warm Oat Nocturne** (`Light` / `Dark` / `System`), standalone **`Optical O`** toolbar icons (`16/32/48/128px`), and the preserved **`APPROVAL LENS`** wordmark.
- **Disposable Sepolia Test-Wallet Onboarding:** Added first-run onboarding acknowledgment gate (`EN`, `PT-BR`, `ES`) across popup and review flows, enforced server-side before any `ALLOW` decision in `--beta`.
- **Truthful Privacy Query Accounting & Report Redaction:** Excluded in-memory Sourcify/4byte session-cache hits (`status: 'cached'`) and locally rejected custom RPC URLs from executed external query counts, and expanded JSON/HTML report sanitization to scrub active wallet addresses and embedded URL tokens across decoded arguments, previews, sub-actions, and logs.
- **WCAG 2.2 AA Contrast & Reduced Motion:** Verified `>= 4.5:1` text contrast across light and dark surfaces (including technical evidence drawers), keyboard navigation, `:focus-visible` outlines, and `prefers-reduced-motion: reduce`.

### Release Engineering
- Added deterministic, byte-for-byte reproducible release packaging (`npm run package:beta` -> `release/approval-lens-v0.5.0-rc.1.zip` + `release/SHA256SUMS.txt` + `release/package-manifest.json`) and automated fresh Chrome profile verification from the unzipped archive (`npm run verify:beta`).

---

## [0.5.0-beta] — 2026-12-01
- Added offline/controlled evaluation harnesses, chain-scoped local contract reputation (`chainIds`), and separate `Permit2` signature expiry vs. allowance expiration decoding.

## [0.4.0] — 2026-11-25
- Added Playwright Chromium Manifest V3 end-to-end security test suite and GitHub Actions CI workflow.

## [0.3.0] — 2026-11-24
- Added 64-fixture drainer & benign evaluation benchmark (`npm run benchmark`) and `docs/BENCHMARK.md`.

## [0.2.5] — 2026-11-24
- Added local-first multi-language support (`en`, `pt-BR`, `es`) across popup, review window, and plain-language summaries.

## [0.2.0] — 2026-11-24
- Added `Multicall3` / batch recursion, `Seaport` zero-consideration and `Blur` zero-price NFT drain detection, `CoW Protocol` order decoding, `EIP-1967` / `EIP-1167` proxy detection, and opt-in Sourcify v2 ABI lookup.

## [0.1.0] — 2026-11-22
- Initial Chrome Manifest V3 extension MVP with `EIP-1193` / `EIP-6963` interception, `ERC-20` / `ERC-721` / `EIP-2612` / `Permit2` decoding, TOCTOU payload freezing, and isolated review window.
