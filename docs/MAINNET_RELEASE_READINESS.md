# Approval Lens `v0.6.0-rc.1` — Mainnet Release Readiness Assessment

**Date:** December 15, 2026
**Release Candidate:** `v0.6.0-rc.1` (`Approval Lens — Mainnet RC`)
**Branch:** `feat/mainnet-rc` *(frozen Sepolia RC `v0.5.0-rc.1` preserved untouched on `main` @ `53097c4` & tag `v0.5.0-rc.1`, plus `release/approval-lens-v0.5.0-rc.1.zip`)*
**Distribution Status:** **Mainnet Release Candidate Built & Verified Offline/E2E — Ready for Independent Security Review & Controlled Founder Acceptance (Not Yet Publicly Distributed)**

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
1. **Unverified Live Mainnet Wallet & Real-dApp Co-Loading Run:** By strict project constraints, no live Mainnet transactions were signed or broadcast and no funded wallets were accessed during migration. Controlled founder manual testing against live **Uniswap, Aave, Lido, CoW Swap, Revoke.cash, and bridge** frontends with real MetaMask/Rabby (inspecting & rejecting, or testing small personal amounts under founder control) + an independent security review remain mandatory before external release.
2. **Wallet Matrix Scope:** Provider hooks follow `EIP-1193` and `EIP-6963`, but only MetaMask (`v13.60.0.0`) has historical real-extension co-loading evidence (on `v0.5.0-rc.1`). Rabby, Coinbase Wallet, and Rainbow have not undergone dedicated real-extension runs.

### Structural Architectural Limitations
1. **No Full EVM Execution Simulation / Trace Diffing:** Approval Lens performs static ABI/schema decoding, local reputation matching, and opt-in read-only RPC/Sourcify checks. It **cannot** predict arbitrary internal state mutations, oracle manipulation, sandwich slippage, or custom contract backdoors (`UNDERSTOOD` never means `"100% Safe"`).
2. **Shared `MAIN`-World Provider Boundary:** `inpage.js` captures intrinsics and pairs a private `MessageChannel` at `document_start`, yet web page scripts and wallet providers share the page's `MAIN` JS context. A custom dApp speaking a proprietary wallet stream directly (bypassing `EIP-1193`/`EIP-6963`) bypasses Approval Lens pre-review (though the wallet extension itself still prompts).
3. **Static Offline Phishing Intelligence Freshness:** `reputation.json` (`2026.12.15-mainnet-v1`) and `community-domains.json` (`2,500` entries synced `2026-11-24`) are build-time static snapshots (`0` background auto-updates for privacy). Zero-day domains/addresses rely on structural risk heuristics rather than blocklists until the next release/sync.
4. **Protocol Decode Depth:** Complex multi-step router commands inside `UniversalRouter.execute(bytes commands, ...)` display command count and deadline locally; full inner swap path decoding still depends on contract simulation or opt-in inspection.

---

## 4. Verification Results (`v0.6.0-rc.1` Mainnet RC)

Run after all code changes on December 15, 2026 (plus full verification re-confirmed after packaging script update):
- **TypeScript (`npm run typecheck`):** Passed (`0` errors)
- **Vitest (`npm test`):** **86/86 passed** across `8` test files (including `tests/mainnet-migration.test.ts`)
- **64-Fixture Benchmark (`npm run benchmark`):** **64/64 exact verdict matches** (`0/32` silent misses, `0/26` benign false alarms)
- **Production Dependencies (`npm audit --omit=dev`):** **`0` vulnerabilities**
- **Triple-Target Builds (`npm run build`):** Built `--dev` (`dist/`), `--beta` (`dist-beta/`), and `--mainnet` (`dist-mainnet/`) cleanly
- **Playwright MV3 E2E (`npm run test:e2e`):** **19/19 passed** (`7/7` `beta.spec.ts` + `9/9` `extension.spec.ts` + `3/3` `mainnet.spec.ts`)
- **Deterministic Packaging & Fresh-Profile Verification (`npm run verify:mainnet`):** **Passed**
  - **Archive Location:** `release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip` (`228,755` bytes, `16` audited files)
  - **Checksum File (`release-mainnet/SHA256SUMS.txt`):** `49a31fd773e1d04acbdb52c668d49ae6e690361025690457dc36d99a96fa4a80`
  - **Manifest Permissions / CSP:** `["storage"]` only (`0` `host_permissions`), `script-src 'self'; object-src 'none'; base-uri 'none';`
  - **Fresh-Profile Checks:** Onboarding (`Continue` disabled until ack -> `Mainnet & L2 protection enabled`), Polygon PoS `0.0000001 POL` micro-transfer formatting, non-duplicate `Recipient` + `Max gas fee` (`Estimated by wallet`), and `0x60806040` `CONTRACT_DEPLOYMENT` detection.
