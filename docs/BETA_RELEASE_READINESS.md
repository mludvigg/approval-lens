# Approval Lens `v0.5.0-rc.1` — Closed Beta Release Readiness

**Date:** December 15, 2026
**Candidate Version:** `v0.5.0-rc.1` (`Approval Lens — Sepolia Closed Beta`)
**Distribution Status:** **Local Release Candidate Prepared for Independent Security Review (Not Yet Distributed)**

---

## Release Artifact & Reproducibility Summary

| Property | Value |
| :--- | :--- |
| **Archive Location** | `release/approval-lens-v0.5.0-rc.1.zip` |
| **Checksum File** | `release/SHA256SUMS.txt` |
| **Archive Size** | `218,018` bytes (`16` audited files) |
| **Deterministic SHA-256** | `9203ad8db67ad715de36272be55f866fa622ac665d35781687b7d6a84e326be7` |
| **Extension Manifest Name** | `Approval Lens — Sepolia Closed Beta` (`manifest_version: 3`) |
| **Extension Permissions** | `["storage"]` only (`0` `host_permissions`, `0` `optional_host_permissions`) |
| **Extension Pages CSP** | `script-src 'self'; object-src 'none'; base-uri 'none';` |
| **Production Dependencies** | `react`, `react-dom`, `viem` (`npm audit --omit=dev`: **`0` vulnerabilities**) |
| **Excluded Artifacts** | `0` sourcemaps, `0` `.env`/credentials, `0` `src/agents/*` harnesses, `0` retired icons |

---

## 1. Implemented and Verified Functionality (Current `v0.5.0-rc.1` Build)

All items below were verified directly against the current `v0.5.0-rc.1` code and compiled `dist-beta/` archive on December 15, 2026:

1. **Separated Restricted-Beta vs. Development Builds (`scripts/build.mjs`):**
   - `npm run build:beta` (`dist-beta/`, `__SEPOLIA_BETA__ = true`) produces the Sepolia-locked Closed Beta distribution.
   - `npm run build:dev` (`dist/`, `__SEPOLIA_BETA__ = false`) remains cleanly separated for multi-chain development and offline evaluation suites.
2. **Enforceable Sepolia-Only Closed-Beta Policy (`src/core/networkPolicy.ts`, `src/background/securityGuards.ts`):**
   - Validates both active wallet `chainIdHex` (`0xaa36a7` / `11155111`) and method-specific chain bindings across `eth_sendTransaction`, `wallet_sendCalls`, `eth_signAuthorization` / `wallet_signAuthorization`, and `eth_signTypedData*` (requiring `EIP712Domain` `chainId: uint256` equal to `11155111`).
   - Hard-blocks non-Sepolia networks, cross-chain Mainnet `Permit` / `EIP-712` payloads, wildcard `EIP-7702` (`chainId: 0`), and unbound raw `personal_sign` / `eth_sign` digests **before** optional external enrichment (`0` external calls on policy-blocked requests).
   - Enforced at both the review UI (`Proceed to wallet` button omitted + policy `role="alert"`) and server-side inside `PendingSessionStore.resolveDecision` / `awaitDecision`.
3. **First-Run Disposable Sepolia Test-Wallet Onboarding (`popup/main.tsx`, `review/main.tsx`, `background/index.ts`):**
   - Requires explicit un-preselected disposable Sepolia test-wallet acknowledgment (`EN`, `PT-BR`, `ES`) on first popup open or first intercepted request.
   - Enforced server-side in `SUBMIT_DECISION`: `ALLOW` is rejected (`{ ok: false }`) in `--beta` until `ACKNOWLEDGE_BETA` has persisted `betaAcknowledged: true`.
4. **Hardened Interception, Bridge Authenticity & MV3 Lifecycle (`inpage`, `content`, `background`):**
   - Private `MessageChannel` (`MessagePort` pair) bootstrapped once at `document_start` with a 256-bit CSPRNG token (`0` runtime `window.postMessage` traffic, `0` leaked `requestId`s).
   - Trusted background SHA-256 payload hash recomputation + frozen TOCTOU parameter snapshots; legacy 1-arg `provider.send(payload)` and JSON-RPC batch signing bypasses closed.
   - `isPrivilegedExtensionPageSender` restricts `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `ACKNOWLEDGE_BETA`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` to top-frame `chrome-extension://<id>` UI pages (with exact `review.html?id=<requestId>` binding), rejecting content-script web renderers.
   - Uniform `5-minute` (`300,000 ms`) session expiration across inpage, pending reads, decision submission, and `chrome.storage.session` MV3 service-worker restart recovery.
   - Live `accountsChanged`, `chainChanged`, and `disconnect` listeners invalidate open reviews (`4001`, `Review interrupted` alert), and pre-handoff `eth_chainId` + `eth_accounts` recheck blocks silent wallet context changes before forwarding.
5. **Optical Precision UI, Accessibility, Privacy Accounting & Report Redaction:**
   - Approved Warm Oat Daytime (default) & Warm Oat Nocturne (`Light` / `Dark` / `System`), `Optical O` icons (`16/32/48/128px`), and original `APPROVAL LENS` wordmark preserved.
   - Automated WCAG 2.2 AA contrast verification (`>= 4.5:1` across primary, muted, and technical-evidence drawer text in both Light and Dark themes), keyboard navigation, `:focus-visible` outlines, and `prefers-reduced-motion: reduce` verified in Playwright.
   - Cached Sourcify/4byte ABI hits (`status: 'cached'`) and locally rejected custom RPC URLs are excluded from executed external query counts (`countExecutedExternalQueries`).
   - Sanitized JSON/HTML exports redact active/owner wallet addresses across decoded arguments, previews, sub-actions, and logs, and strip URL paths/queries/fragments.
6. **Packaged Fresh-Profile Verification (`npm run verify:beta`):**
   - Confirmed byte-for-byte deterministic ZIP SHA-256 across consecutive builds, unpacked via `unzip` into a clean temporary directory, and verified in a completely fresh Chromium profile (onboarding, Sepolia transaction approval, and Mainnet `0x1` policy hard-block).

### Current Local Verification Evidence (December 15, 2026)

| Suite | Command | Actual Result |
| :--- | :--- | :--- |
| TypeScript strict check | `npm run typecheck` | **Passed** (`0` errors) |
| Unit, i18n, redaction & security guards | `npm test` | **81/81 passed** (`7` test files) |
| Offline drainer & benign benchmark | `npm run benchmark` | **64/64 exact verdicts** (`0/32` silent misses, `0/26` standard benign false alarms) |
| Production dependency audit | `npm audit --omit=dev` | **0 vulnerabilities** |
| Dev + Restricted-Beta builds | `npm run build` | **Passed** (`dist/` + `dist-beta/`) |
| Chromium MV3 E2E (`dev` + `beta` + `a11y`) | `npm run test:e2e` | **16/16 passed** (`7/7` in `e2e/beta.spec.ts` + `9/9` in `e2e/extension.spec.ts`) |
| Reproducible ZIP + Fresh-Profile RC test | `npm run verify:beta` | **Passed** (`SHA-256: 9203ad8d...4e326be7`, `16` audited files) |

---

## 2. Implemented Functionality Requiring Separately Authorized Acceptance

- **Real MetaMask `v13.60.0` Co-Loading on Final `v0.5.0-rc.1` Restricted Build:**
  - Real MetaMask co-loading, Sepolia transaction confirmation, and drainer blocking were historically validated on earlier December 8 builds (`docs/reports/REAL_METAMASK_VALIDATION_REPORT.md` and `docs/reports/SECURITY_HARDENING_REPORT.md`).
  - Per release discipline, **those historical runs predate the Optical Precision UI, split `--beta` distribution, onboarding gate, and wallet-context invalidation guards**, and therefore do **not** establish final wallet compatibility for `v0.5.0-rc.1`.
  - Live real-wallet acceptance against `release/approval-lens-v0.5.0-rc.1.zip` using a disposable Sepolia test wallet remains a separately authorized acceptance step prior to inviting beta testers.

---

## 3. Known Limitations and Residual Security Risks

1. **No Full EVM Execution Simulation:** Approval Lens decodes calldata, typed-data schemas, local threat intelligence, and optional read-only RPC/Sourcify metadata. Custom or unverified contract bytecode can still transfer deposited ETH or internal balances without matching static permission patterns (`UNANALYZED` / `REVIEW_NEEDED` warnings remain essential).
2. **Shared MAIN-World JavaScript Environment:** Although `inpage.js` captures intrinsics at `document_start` and communicates over a private `MessagePort` pair, any hostile page script executing earlier or exploiting browser/wallet bugs shares the `MAIN` world. Approval Lens mitigates `window.postMessage` spoofing and late provider overwrites, not a compromised browser renderer or malicious other extensions.
3. **Provider Scope Boundaries:** Only page-initiated `EIP-1193` / `EIP-6963` requests on `http://` and `https://` documents are intercepted. Wallet-internal swaps/transfers, WalletConnect mobile QR sessions that bypass injected providers, and non-EVM chains are out of scope.
4. **Static Bundled Threat-Intelligence Snapshot:** Local malicious domain/address reputation (`reputation.json`) is a point-in-time snapshot; zero-day phishing domains rely on structural permission rules (`UNLIMITED_ERC20_APPROVAL`, `SEAPORT_ZERO_CONSIDERATION_DRAIN`, `EIP7702_EOA_DELEGATION`, `EOA_SPENDER_DETECTED`, etc.) rather than domain blocklists alone.
5. **Unbound Signatures Blocked in Sepolia Beta:** `personal_sign` and raw `eth_sign` carry no verifiable `chainId` binding and are intentionally blocked in the Sepolia-only Closed Beta build (dApps using SIWE `personal_sign` login will have that login signature blocked under `--beta`).

---

## 4. Remaining Gates Before Closed Beta Distribution

There are **zero open engineering code blockers** for the local `v0.5.0-rc.1` release candidate. Before sharing `approval-lens-v0.5.0-rc.1.zip` with external beta testers, complete the planned human/independent gates:

1. **Independent Security & Release Review (Milestone 5):** Review the frozen `v0.5.0-rc.1` candidate (`release/approval-lens-v0.5.0-rc.1.zip` and source checkpoint) with an independent reviewing agent and adjudicate any findings.
2. **Separately Authorized Real MetaMask Sepolia Acceptance:** Validate the packaged `v0.5.0-rc.1` archive alongside real MetaMask in an isolated profile using a disposable Sepolia wallet.
3. **Personal Hands-On Walkthrough (Milestone 6):** Perform personal testing using [INSTALL.md](./INSTALL.md) and [TESTER_GUIDE.md](./TESTER_GUIDE.md) before inviting the restricted tester cohort.

---

## 5. Features Intentionally Postponed Until After Closed Beta

- Live multi-agent telemetry dashboard and additional autonomous LLM personas.
- Additional wallet extension certification beyond the primary MetaMask target.
- Multi-chain / Mainnet general user release (pending post-beta security audit and SIWE/chain-policy UX decisions).
- Full EVM transaction state simulation / tenderly-style trace diffing.
- Public marketing website and Chrome Web Store submission.
