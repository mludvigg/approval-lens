# Approval Lens `v0.5.0-rc.1` — Closed Beta Release Readiness

**Date:** December 15, 2026
**Candidate Version:** `v0.5.0-rc.1` (`Approval Lens — Sepolia Closed Beta`)
**Distribution Status:** **Final Local Release Candidate Validated — Ready for Independent Security Review & Personal Hands-On Testing (Not Yet Distributed)**

---

## Release Artifact & Reproducibility Summary

| Property | Value |
| :--- | :--- |
| **Archive Location** | `release/approval-lens-v0.5.0-rc.1.zip` |
| **Checksum File** | `release/SHA256SUMS.txt` |
| **Extension Source Commit** | `a249a4ca3e15b6decc630e34dae005b2b312e6ff` (`a249a4c`) |
| **Archive Size** | `218,025` bytes (`16` audited files) |
| **Deterministic SHA-256** | `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09` |
| **Extension Manifest Name** | `Approval Lens — Sepolia Closed Beta` (`manifest_version: 3`) |
| **Extension Permissions** | `["storage"]` only (`0` `host_permissions`, `0` `optional_host_permissions`) |
| **Extension Pages CSP** | `script-src 'self'; object-src 'none'; base-uri 'none';` |
| **Production Dependencies** | `react`, `react-dom`, `viem` (`npm audit --omit=dev`: **`0` vulnerabilities**) |
| **Excluded Artifacts** | `0` sourcemaps, `0` `.env`/credentials, `0` `src/agents/*` harnesses, `0` retired icons |

---

## 1. Implemented and Verified Functionality (Current `v0.5.0-rc.1` Package)

All items below were verified directly against the frozen `v0.5.0-rc.1` source (`a249a4c`) and the actual packaged `release/approval-lens-v0.5.0-rc.1.zip` archive on December 15, 2026:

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
6. **Real MetaMask `v13.60.0.0` Acceptance on the Actual Packaged `v0.5.0-rc.1` Archive (`npm run agents:metamask`):**
   - Co-loaded official MetaMask `v13.60.0.0` (`FIRST`) and unpacked `release/approval-lens-v0.5.0-rc.1.zip` (`SECOND`, SHA-256 verified against `release/SHA256SUMS.txt` prior to unpack) in an isolated temporary Chrome profile using an exclusively disposable Sepolia test wallet (`0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`), with `0` page errors.
   - Verified first-run onboarding (`Continue` locked until disposable-Sepolia acknowledgment), Optical Precision `Settings ›` view, Nocturne Dark / Warm Oat Light theme switching, and `EIP-6963` discovery (`eth_requestAccounts` bypassed Approval Lens cleanly).
   - **Verified `ALLOW` + Live Sepolia On-Chain Confirmation:** Harmless `0.00001 SepoliaETH` transfer held prior to MetaMask (`notification.html` `hasPendingApproval = false`), forwarded on *Proceed to wallet*, confirmed in MetaMask, and independently verified on Sepolia in **Block `#12343399`** (`tx: 0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd`, `status = success`, sender nonce **`10 → 11`**).
   - **Verified `BLOCK` on Malicious Unlimited Drainer:** `SepoliaUSDC.approve(0xbad0…0bad, MAX_UINT256)` locked behind critical acknowledgment checkbox; clicking *Block request (Recommended)* rejected with `4001`, left MetaMask `notification.html` idle (`0` popups, `hasPendingApproval = false`), and preserved on-chain nonce (`11`) and `SepoliaUSDC.allowance` (`0`).
   - **Verified Sepolia-Only Restricted-Network Policy Alongside Real MetaMask:** Both a cross-chain Mainnet `EIP-2612 Permit` (`domain.chainId = 1` while connected to Sepolia) and an active Ethereum Mainnet (`0x1`) `eth_sendTransaction` triggered the `CLOSED_BETA_SEPOLIA_ONLY_POLICY` alert, omitted *Proceed to wallet* (`count = 0`), rejected with `4001`, and never reached MetaMask (`0` popups, `hasPendingApproval = false`).
   - Full evidence: [REAL_METAMASK_VALIDATION_REPORT.md](./reports/REAL_METAMASK_VALIDATION_REPORT.md) (`14` files + `trace.zip` scanned clean for `0` secret bytes).

### Final Verification & CI Parity Evidence (December 15, 2026)

| Suite | Command | Actual Result |
| :--- | :--- | :--- |
| TypeScript strict check (CI step 1) | `npm run typecheck` | **Passed** (`0` errors) |
| Unit, i18n, redaction & security guards (CI step 2) | `npm test` | **81/81 passed** (`7` test files) |
| Offline drainer & benign benchmark (CI step 3) | `npm run benchmark` | **64/64 exact verdicts** (`0/32` silent misses, `0/26` standard benign false alarms) |
| Dev + Restricted-Beta builds (CI step 4) | `npm run build` | **Passed** (`dist/` + `dist-beta/`) |
| Chromium MV3 E2E (`dev` + `beta` + `a11y`, CI step 5) | `npm run test:e2e` | **16/16 passed** (`7/7` in `e2e/beta.spec.ts` + `9/9` in `e2e/extension.spec.ts`) |
| Production dependency audit | `npm audit --omit=dev` | **0 vulnerabilities** |
| Reproducible ZIP + Fresh-Profile RC test | `npm run verify:beta` | **Passed** (`SHA-256: eca2527b...bd9f9b09`, `16` audited files) |
| Real MetaMask `v13.60.0.0` Packaged RC Acceptance | `npm run agents:metamask` | **Passed** (`6/6` steps, Sepolia Block `#12343399`, `0` secret bytes in trace) |

> **CI Status Note:** Every command in `.github/workflows/ci.yml` passes locally against `v0.5.0-rc.1`. Remote GitHub Actions runs on the `v0.5.0-rc.1` commits remain pending until the branch is pushed after independent review (remote push is intentionally withheld during pre-distribution freeze).

---

## 2. Known Limitations and Residual Security Risks

1. **No Full EVM Execution Simulation:** Approval Lens decodes calldata, typed-data schemas, local threat intelligence, and optional read-only RPC/Sourcify metadata. Custom or unverified contract bytecode can still transfer deposited ETH or internal balances without matching static permission patterns (`UNANALYZED` / `REVIEW_NEEDED` warnings remain essential).
2. **Shared MAIN-World JavaScript Environment:** Although `inpage.js` captures intrinsics at `document_start` and communicates over a private `MessagePort` pair, any hostile page script executing earlier or exploiting browser/wallet bugs shares the `MAIN` world. Approval Lens mitigates `window.postMessage` spoofing and late provider overwrites, not a compromised browser renderer or malicious other extensions.
3. **Provider Scope Boundaries:** Only page-initiated `EIP-1193` / `EIP-6963` requests on `http://` and `https://` documents are intercepted. Wallet-internal swaps/transfers, WalletConnect mobile QR sessions that bypass injected providers, and non-EVM chains are out of scope.
4. **Static Bundled Threat-Intelligence Snapshot:** Local malicious domain/address reputation (`reputation.json`) is a point-in-time snapshot; zero-day phishing domains rely on structural permission rules (`UNLIMITED_ERC20_APPROVAL`, `SEAPORT_ZERO_CONSIDERATION_DRAIN`, `EIP7702_EOA_DELEGATION`, `EOA_SPENDER_DETECTED`, etc.) rather than domain blocklists alone.
5. **Unbound Signatures Blocked in Sepolia Beta:** `personal_sign` and raw `eth_sign` carry no verifiable `chainId` binding and are intentionally blocked in the Sepolia-only Closed Beta build (dApps using SIWE `personal_sign` login will have that login signature blocked under `--beta`).
6. **Wallet Matrix Scope:** Real-wallet co-loading acceptance has been verified against MetaMask `v13.60.0.0` on Chromium; other EIP-6963 wallets (e.g., Rabby, Coinbase Wallet) use the same standard provider hooks but have not undergone dedicated real-extension acceptance runs for `v0.5.0-rc.1`.

---

## 3. Remaining Human / Review Steps Before Closed Beta Invitations

There are **zero open engineering or automated acceptance blockers** for `v0.5.0-rc.1`. Remaining pre-distribution gates are strictly review and human sign-off:

1. **Milestone 5 — Independent Security & Release Review:** Conduct the planned independent review on the frozen `v0.5.0-rc.1` source (`a249a4c`) and packaged archive (`release/approval-lens-v0.5.0-rc.1.zip`).
2. **Milestone 6 — Personal Hands-On Evaluation:** Complete personal hands-on testing using [INSTALL.md](./INSTALL.md) and [TESTER_GUIDE.md](./TESTER_GUIDE.md) in a dedicated profile with a disposable Sepolia wallet before sharing with the restricted closed-beta tester group.

---

## 4. Features Intentionally Postponed Until After Closed Beta

- Live multi-agent telemetry dashboard and additional autonomous LLM personas.
- Additional wallet extension certification beyond MetaMask.
- Multi-chain / Mainnet general user release (pending post-beta security audit and SIWE/chain-policy UX decisions).
- Full EVM transaction state simulation / trace diffing.
- Public marketing website and Chrome Web Store submission.
