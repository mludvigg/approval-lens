# Changelog

All notable changes to **Approval Lens** are documented in this file.

## [0.6.0-rc.1] — 2026-12-15 (Mainnet Release Candidate)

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
