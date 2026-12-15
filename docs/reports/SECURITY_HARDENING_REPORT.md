# Approval Lens (`v0.5.0-beta`) — Step 1 Pre-Beta Security Hardening Report

> **Baseline Audited:** Git checkpoint `d3aff7e` (`v0.5.0-beta` post-MetaMask integration)
> **Audit & Hardening Date:** `2026-12-08`
> **Target Milestone:** Restricted Closed Beta Readiness *(disposable test wallets only; non-custodial Chrome Manifest V3 extension)*
> **Companion Specifications:** [docs/THREAT_MODEL.md](../THREAT_MODEL.md) · [docs/ARCHITECTURE.md](../ARCHITECTURE.md) · [docs/reports/REAL_METAMASK_VALIDATION_REPORT.md](./REAL_METAMASK_VALIDATION_REPORT.md)

---

## 1. Executive Summary

Prior to this hardening pass, we audited the actual `d3aff7e` implementation line-by-line across all seven pre-beta security blockers rather than assuming prior work was complete or incomplete:

* **2 blockers were completely unimplemented (`0%` mitigated):**
  1. **`MAIN`-world `ALLOW` message spoofing (`window.postMessage` forgery):** Reproduced live in Chromium via Playwright — a 12-line page listener intercepted `requestId` on `window` and forged an `INSPECT_DECISION: ALLOW` reply in `< 1 ms`, forwarding an unlimited wallet-drainer transaction to the wallet before the user interacted with Approval Lens.
  2. **`EIP-7702` `authorizationList` blind spot:** Type-`0x04` EOA code-delegation transactions with empty calldata (`data: '0x'`, `value: '0x0'`) were misclassified as harmless `0 ETH` `NATIVE_TRANSFER` requests (`UNDERSTOOD — No known risk flags matched`), even when delegating full EOA execution authority to a malicious contract across all chains (`chainId = 0`).
* **5 blockers were only partially implemented and contained concrete bypasses, async races, or configuration footguns:**
  3. **Legacy `provider.send` bypass:** 2-arg `send(method, params)` and `send(payload, cb)` were hooked, **but** 1-arg `provider.send(payloadObj)` (without callback) fell straight through to `target.send`, and JSON-RPC batch arrays (`sendAsync([tx], cb)` / `send([tx])`) bypassed single-object `payload.method` checks (reproduced live in Chromium E2E).
  4. **Popup-storm DoS race:** `pendingMap.size >= 5` was checked *before* three async `await` boundaries (`hashRpcPayload`, `analyzeRequest`, `chrome.storage.session.set`), allowing an 8-call `Promise.all` burst in Chromium E2E to spawn **all `8` OS popup windows simultaneously**. Sequential `while(true)` retry floods and oversized IPC payloads were also unthrottled.
  5. **MV3 service-worker termination mid-review:** While `review.html` opened a `15s` keepalive port, terminating `background.js` via Chromium CDP (`ServiceWorker.stopAllWorkers`) immediately rejected the dApp's `sendMessage` channel while leaving `review.html` open against an orphaned `chrome.storage.session` record whose *Proceed* and window-close actions no-oped.
  6. **Trusted background payload hash recomputation:** `background.ts` recomputed `hashRpcPayload` for UI display, **but never verified** it against the `payloadHash` sent from `inpage.ts`, nor bound `ALLOW` replies back to `expectedPayloadHash` in `inpage.ts`.
  7. **Custom RPC URL validation & malformed external responses:** `resolveRpcUrl` checked only `customRpcUrl.trim().startsWith('http')`, permitting cleartext `http://` (MITM), credentialed URLs, `localhost`, RFC-1918 private LAN IPs, and cloud metadata `169.254.169.254` (SSRF). Additionally, malformed non-hex `eth_getCode` strings (`"error"`) evaluated to `spenderIsContract = true` (falsely suppressing `EOA_SPENDER_DETECTED`), and untrusted custom RPC `decimals()` responses could overwrite locally verified `USDC` decimals (`6 → 36`).

All seven blockers now have verified mitigations, Red→Green Vitest unit coverage ([tests/security-hardening.test.ts](../../tests/security-hardening.test.ts)), Red→Green Chromium MV3 Playwright E2E coverage ([e2e/extension.spec.ts](../../e2e/extension.spec.ts)), and a passing live post-hardening MetaMask `v13.60.0` Sepolia validation run ([REAL_METAMASK_VALIDATION_REPORT.md](./REAL_METAMASK_VALIDATION_REPORT.md)).

---

## 2. Blocker-by-Blocker Audit, Mitigation & Test Evidence

### 2.1 Blocker 1 — Legacy `provider.send` Interception Bypass & Batch Smuggling
* **Pre-Hardening Status (`d3aff7e`):** **Partially Implemented (Vulnerable to 1-Arg & Batch Array Bypasses)**
  * In `src/inpage/index.ts`, `send(payload, cb)` checked `typeof cb === 'function'`. Calling 1-arg `ethereum.send({ method: 'eth_sendTransaction', params })` skipped interception and called `target.send!(...sendArgs)`.
  * Passing a JSON-RPC batch array (`sendAsync([tx], cb)`, `send([tx])`, or `request([tx])`) evaluated `payload.method` as `undefined` and passed straight through to the underlying wallet.
* **TDD Red Reproduction:** Playwright E2E test `blocks legacy 1-arg provider.send(payload) bypass and JSON-RPC batch array smuggling` failed (`Expected: 4001, Received: 0`) with the smuggled transaction reaching `window.__walletForwardedRequests`.
* **Mitigation Implemented ([src/inpage/index.ts](../../src/inpage/index.ts)):**
  * Added `batchContainsInterceptedOrInvalidCall(batch)`: any JSON-RPC array passed to `request`, `sendAsync`, or `send` that contains an intercepted signing method or malformed item is rejected fail-closed (`code: 4001`), while pure read-only batches (`eth_call`, `eth_blockNumber`) continue to pass through.
  * Routed 1-arg `provider.send(payloadObject)` through `proxy.request` (returning a JSON-RPC envelope Promise after user approval) and normalized parameters via `normalizeParams` across all `send` overloads.
* **Regression Coverage:** [e2e/extension.spec.ts](../../e2e/extension.spec.ts) Test `#7` (`PASSED`, `86 ms`).

---

### 2.2 Blocker 2 — `EIP-7702` `authorizationList` Blind Spot
* **Pre-Hardening Status (`d3aff7e`):** **Unimplemented (`0` references in `src/`)**
  * `decodeTransaction` checked `!data || data === '0x'` before inspecting transaction type or fields, classifying an `EIP-7702` (`type: '0x4'`) EOA code-delegation transaction with `data: '0x'` and `value: '0x0'` as `NATIVE_TRANSFER` → **`UNDERSTOOD`**.
* **Mitigation Implemented ([src/core/decoders/calldata.ts](../../src/core/decoders/calldata.ts), [src/core/analyzer.ts](../../src/core/analyzer.ts), [src/shared/protocol.ts](../../src/shared/protocol.ts), [src/core/i18n.ts](../../src/core/i18n.ts), [src/core/format.ts](../../src/core/format.ts)):**
  * Added `wallet_signAuthorization` and `eth_signAuthorization` to `INTERCEPTED_METHODS`.
  * Extracted `EIP-7702` delegations (`type: 4 | '0x4' | '0x04'`, `authorizationList`, `authorizations`, and `wallet_sendCalls` `capabilities.authorizationList` / sub-calls) into `DecodedAction` kind `EIP7702_AUTHORIZATION` (preserving any attached inner calldata as `subActions`).
  * Checked every delegated implementation contract against `checkMaliciousAddress` (`KNOWN_MALICIOUS`, `CRITICAL`) and chain-scoped `lookupKnownContract`.
  * Added `CRITICAL` finding `EIP7702_EOA_DELEGATION` (automatically locking *Proceed to wallet* behind the mandatory danger-acknowledgment checkbox in `review.html`) and `CRITICAL` finding `EIP7702_CROSS_CHAIN_ZERO_ID` whenever `chainId === 0` authorizes replay across all EVM networks. Localized across `EN`, `PT-BR`, and `ES`.
* **Regression Coverage:** [tests/security-hardening.test.ts](../../tests/security-hardening.test.ts) (`3` unit tests covering empty-data `0x4` tx, malicious drainer + `chainId = 0` wildcard, `wallet_sendCalls` batch smuggling, `wallet_signAuthorization`, and `EN`/`PT-BR`/`ES` i18n — `PASSED`).

---

### 2.3 Blocker 3 — `MAIN`-World `ALLOW` Message Spoofing & Shared-World Hardening
* **Pre-Hardening Status (`d3aff7e`):** **Vulnerable (Complete Pre-Review Bypass Reproduced)**
  * `inpage.ts` broadcast `INSPECT_REQUEST` (containing `requestId`) via `window.postMessage` and accepted any `window.postMessage` carrying `{ channel: 'APPROVAL_LENS_V1', direction: 'TO_INPAGE', type: 'INSPECT_DECISION', requestId, decision: 'ALLOW' }`.
* **TDD Red Reproduction:** Playwright E2E test `defeats MAIN-world ALLOW postMessage spoofing and leaks 0 requestIds onto window` failed: the malicious page listener captured `requestId` and forged `ALLOW`, causing `[maliciousUnlimited] Passed to wallet -> result: "0xabab…"` before the user clicked anything in `review.html`.
* **Mitigation Implemented ([src/inpage/index.ts](../../src/inpage/index.ts), [src/content/index.ts](../../src/content/index.ts), [src/shared/protocol.ts](../../src/shared/protocol.ts)):**
  * **Early Intrinsic Capture:** `inpage.ts` runs at `document_start` and captures clean lexical bindings (`SafeProxy`, `SafeMap`, `SafeWeakMap`, `SafePromise`, `Object.freeze`, `Object.defineProperty`, `crypto.getRandomValues`, `Event.prototype.stopImmediatePropagation`, `MessagePort.prototype.postMessage`) before any untrusted page `<script>` executes.
  * **Private `MessageChannel` Pairing:** At `document_start`, `inpage.ts` (`MAIN`) and `content.ts` (`ISOLATED`) exchange a one-time 256-bit CSPRNG secret via `document.documentElement` (`data-al-bridge-boot`), synchronously deleting the attribute inside Chrome's `document_start` injection phase before HTML `<script>` parsing begins. `content.ts` transfers `channel.port2` once; `inpage.ts`'s `#1` capture-phase listener verifies the 256-bit secret, calls `stopImmediatePropagation()` so no page listener sees the event or port, removes the listener permanently, and zeroes the secret.
  * **Zero Runtime `window.postMessage` Surface:** All `INSPECT_REQUEST` and `INSPECT_DECISION` messages travel exclusively over the private `MessagePort` pair (`0` `requestId`s leaked onto `window`; forged `window.postMessage` events have zero effect). If the private port is unavailable, `inpage.ts` fails closed (`4001`).
* **Regression Coverage:** [e2e/extension.spec.ts](../../e2e/extension.spec.ts) Test `#6` (`PASSED`, `135 ms`: `leakedIds = 0`, `forwardedCount = 0`).

---

### 2.4 Blocker 4 — Popup-Storm & Payload-Size Denial of Service
* **Pre-Hardening Status (`d3aff7e`):** **Partially Implemented (Async Race & Sequential Loop Vulnerable)**
  * `pendingMap.size >= 5` was checked prior to async hashing, RPC/Sourcify analysis, and `chrome.storage.session.set`, allowing concurrent requests to race past the check.
* **TDD Red Reproduction:** Playwright E2E test `prevents concurrent popup-storm DoS by opening at most 1 review popup per origin` fired `8` concurrent `eth_sendTransaction` calls and spawned **`8` separate popup windows** (`Expected length: 1, Received length: 8`).
* **Mitigation Implemented ([src/background/securityGuards.ts](../../src/background/securityGuards.ts), [src/background/index.ts](../../src/background/index.ts), [src/content/index.ts](../../src/content/index.ts)):**
  * Built `PopupStormLimiter` with **synchronous pre-`await` slot reservation** (`tryAcquire` runs on tick `0` of `INSPECT_REQUEST`, released in `finally`):
    * `maxConcurrentPerOrigin = 1` (at most 1 active review window per site)
    * `maxConcurrentGlobal = 3` across distinct tabs/origins
    * Duplicate `requestId` rejection
    * Sliding-window burst limiter (`maxRequestsPerWindow = 8` per `5,000 ms` per origin) to break tight `while(true)` retry loops after a user clicks *Block*.
  * Enforced `MAX_IPC_PAYLOAD_CHARS = 300_000` (`300 KB`) on serialized `params` in both `content.ts` and `background.ts`.
* **Regression Coverage:** [tests/security-hardening.test.ts](../../tests/security-hardening.test.ts) (`2` unit tests) + [e2e/extension.spec.ts](../../e2e/extension.spec.ts) Test `#8` (`PASSED`, `577 ms`: `1` popup opened, `7` flooded requests rejected immediately with `4001`).

---

### 2.5 Blocker 5 — MV3 Service Worker Lifecycle & Pending Request Persistence
* **Pre-Hardening Status (`d3aff7e`):** **Partially Implemented (Keepalive Only; Dropped & Orphaned on Force-Stop)**
  * Decision callbacks and `chrome.windows.onRemoved` lived exclusively in volatile in-memory `pendingMap`.
* **TDD Red Reproduction:** Playwright E2E test `recovers pending inspection across MV3 service worker termination during an active review session` stopped the worker via Chromium CDP (`ServiceWorker.stopAllWorkers`) while `review.html` was open; the dApp request immediately failed (`Approval Lens background service was unavailable`) and clicking *Proceed to wallet* in the still-open `review.html` silently did nothing.
* **Mitigation Implemented ([src/background/securityGuards.ts](../../src/background/securityGuards.ts), [src/background/index.ts](../../src/background/index.ts), [src/content/index.ts](../../src/content/index.ts), [src/ui/review/main.tsx](../../src/ui/review/main.tsx)):**
  * Implemented `PendingSessionStore` backed by `chrome.storage.session`, persisting `status` (`PENDING` / `RESOLVED`), `result`, `payloadHash`, `windowId`, `createdAtMs`, and Chrome-verified `senderOrigin` + `tabId`.
  * Added `AWAIT_PENDING_DECISION` reconnection in `content.ts` (strictly validating matching `sender.origin` and `sender.tab.id` so no other tab can poll or hijack `requestId`, and checking `chrome.windows.get(windowId)` so any window closed while the worker was dead fails closed immediately).
  * Updated `chrome.windows.onRemoved` to scan `chrome.storage.session` on cold starts and added automatic keepalive port reconnection in `review/main.tsx`.
* **Regression Coverage:** [tests/security-hardening.test.ts](../../tests/security-hardening.test.ts) (`2` unit tests covering cold-restart `ALLOW`, hijack rejection, window-closed-while-dead fail-closed, and cold `onRemoved`) + [e2e/extension.spec.ts](../../e2e/extension.spec.ts) Test `#9` (`PASSED`: real CDP `ServiceWorker.stopAllWorkers` mid-review → user clicks *Proceed* → frozen `100 USDC` payload delivered cleanly).

---

### 2.6 Blocker 6 — Trusted Background Payload Hash Recomputation & Bidirectional Binding
* **Pre-Hardening Status (`d3aff7e`):** **Partially Implemented (Recomputed, Not Cross-Verified)**
  * `background.ts` recomputed `hashRpcPayload` for UI display but ignored mismatches with `message.payloadHash` and did not return the digest on `ALLOW`.
* **Mitigation Implemented ([src/background/securityGuards.ts](../../src/background/securityGuards.ts), [src/background/index.ts](../../src/background/index.ts), [src/content/index.ts](../../src/content/index.ts), [src/inpage/index.ts](../../src/inpage/index.ts)):**
  * `verifyBridgePayloadHash` recomputes canonical SHA-256 in `background.ts` and rejects fail-closed (`BLOCK`) if `claimedHash !== verifiedHash`.
  * `ALLOW` decisions carry `payloadHash: verifiedHash` back through `content.ts` to `inpage.ts`, which asserts `data.payloadHash === pending.expectedPayloadHash` before forwarding `safeClone(frozenParams)` to the wallet.
  * Tightened `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` in `background.ts` to enforce `sender.id === chrome.runtime.id`.
* **Regression Coverage:** [tests/security-hardening.test.ts](../../tests/security-hardening.test.ts) (`PASSED`) + end-to-end verification across all `ALLOW` flows in Playwright E2E & real MetaMask Sepolia run.

---

### 2.7 Blocker 7 — Custom RPC URL Validation & Malformed External Responses
* **Pre-Hardening Status (`d3aff7e`):** **Vulnerable on URL Validation; Partial on Response Parsing**
  * `resolveRpcUrl` accepted any string starting with `'http'`; `saveSettings` had no validation; `eth_getCode` treated non-hex strings like `"error"` as deployed contract code (`spenderIsContract = true`); custom RPC `decimals()` could override verified local token decimals; external text was not stripped of Unicode BiDi overrides.
* **Mitigation Implemented ([src/core/rpc.ts](../../src/core/rpc.ts), [src/core/abiLookup.ts](../../src/core/abiLookup.ts), [src/core/analyzer.ts](../../src/core/analyzer.ts), [src/background/index.ts](../../src/background/index.ts), [src/ui/popup/main.tsx](../../src/ui/popup/main.tsx)):**
  * Added `validateCustomRpcUrl` enforced in `UPDATE_SETTINGS`, `PopupApp` UI, and `fetchOnChainContext`: requires `https://`, forbids embedded URL credentials, and blocks `localhost`, loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), RFC-1918 (`10/8`, `172.16/12`, `192.168/16`), link-local / cloud metadata (`169.254/16`, `fe80::/10`), CGNAT (`100.64/10`), unique-local (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:`), multicast, and integer-encoded IP literals.
  * Enforced `512 KB` response body caps and strict JSON-RPC object envelope checks in `rpc.ts` and `abiLookup.ts`.
  * Required valid even-length hex bytecode (`/^0x([0-9a-fA-F]{2})+$/`) before setting `spenderIsContract = true` (`undefined` on malformed responses).
  * Added `sanitizeExternalText` stripping ASCII/C1 control and Unicode BiDi override characters (`\u202A–\u202E`, `\u2066–\u2069`) from external `symbol()`, `contractName`, and `4byte` signatures.
  * Pinned chain-verified local `knownContracts` `decimals` and `symbol` in `analyzer.ts` so a compromised custom RPC cannot spoof `USDC` decimals to disguise large approvals.
* **Regression Coverage:** [tests/security-hardening.test.ts](../../tests/security-hardening.test.ts) (`20` forbidden SSRF/cleartext URL vectors + malformed `eth_getCode` + BiDi override + `1,000,000 USDC` decimals-spoofing attack — `PASSED`).

---

## 3. Post-Hardening Verification Summary

All suites were executed cleanly on the hardened build (`2026-12-08`):

| Verification Suite | Command | Result | Key Evidence |
|---|---|---|---|
| **TypeScript Strict Check** | `npm run typecheck` | **PASS (`0` errors)** | Full strict typing across `src/`, `tests/`, and `e2e/` |
| **Unit, Decoder & Security Suite** | `npm test` | **PASS (`7/7` files, `50/50` tests)** | Includes `10` new TDD regression tests in `tests/security-hardening.test.ts` |
| **64-Fixture Threat Benchmark** | `npm run benchmark` | **PASS (`64/64` exact verdicts)** | `0 / 32` silent attack misses (`0.0%`), `0 / 26` standard benign false alarms, `0.03 ms` p50 |
| **Chromium MV3 Playwright E2E** | `npm run test:e2e` | **PASS (`9/9` E2E tests)** | Includes live `postMessage` spoofing, 1-arg `send` & batch smuggling, 8-way popup storm, and CDP SW kill/restart |
| **Real MetaMask `v13.60.0` Sepolia Validation** | `npm run agents:metamask` | **PASS (Exit `0`)** | Co-loaded `MetaMask FIRST, Approval Lens SECOND`; confirmed live Sepolia tx [`0x38c0aaf6…c0c9`](https://sepolia.etherscan.io/tx/0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9) in Block `#12298245` (`nonce 8 → 9`); blocked `SepoliaUSDC` drainer (`0` pending MetaMask approvals, `allowance = 0`); `11` files + `trace.zip` scanned clean (`0` leaked secrets) |

---

## 4. Unresolved Architectural Risks & Honest Limitations

These limitations are inherent to a local-first Chrome MV3 extension operating without a cloud simulation backend or wallet-core integration, and are explicitly documented in [docs/THREAT_MODEL.md](../THREAT_MODEL.md):

1. **Shared `MAIN`-World Wallet Wire-Protocol Bypass:**
   * Approval Lens hardens its own `inpage.js` intrinsics and uses an isolated `MessageChannel` to `content.js`, preventing forged `ALLOW` decisions over `window.postMessage`. However, because `inpage.js`, the dApp, and the wallet's injected script share the page's `MAIN` JS world, a hostile page script that completely ignores `window.ethereum` / `EIP-6963` and speaks a wallet's proprietary internal `window.postMessage` stream protocol directly to the wallet's content script could trigger a raw wallet prompt without invoking EIP-1193 hooks. *(The user's wallet still requires manual confirmation, so no silent signing occurs.)*
2. **No Full EVM State Simulation / Arbitrary Bytecode Decompilation:**
   * Custom contract functions without local ABI rules (or verified via Sourcify with malicious internal state transitions) are surfaced as `UNANALYZED` or `REVIEW_NEEDED` rather than simulated against forked chain state.
3. **Wallet-Internal Flows:**
   * Actions initiated directly inside MetaMask's own extension popup (e.g., built-in MetaMask Swaps or internal Smart Account prompts) do not traverse `window.ethereum` and are outside dApp-interceptor scope.
4. **DNS Rebinding on User-Configured Custom HTTPS Domains:**
   * `validateCustomRpcUrl` blocks non-HTTPS schemes, `localhost`, and private/loopback/metadata IP literals, but browser `fetch` in MV3 does not expose post-DNS resolved IPs if a user manually enters an attacker-controlled HTTPS domain with a valid TLS certificate that rebinds to a private IP.

---

## 5. Remaining Closed Beta Release Blockers

With **Step 1 (Security Hardening)** and **Real MetaMask `v13.60.0` Integration** both verified, only lightweight product-readiness items remain before tagging the **Restricted Closed Beta (Disposable Test Wallets Only)**:

1. **First-Run Beta Disclaimer & Test-Wallet Onboarding Gate (UX / Safety Guardrail):**
   * Surface a clear, one-time onboarding acknowledgment in `popup.html` / first `review.html` session explicitly stating that `v0.5.0-beta` is a **restricted beta for disposable test wallets (Sepolia)** and must not yet be relied upon as the sole safeguard for high-value mainnet assets.
2. **UI & Error-State Consistency Pass:**
   * Final review of unsupported RPC method messaging, expired/missing pending-session UI copy across `EN` / `PT-BR` / `ES`, and light/dark theme contrast across `popup.html` and `review.html`.
3. **Tester Installation & Packaging Bundle:**
   * Provide a single command (`npm run package:beta` producing a clean `approval-lens-v0.5.0-beta.zip` from `dist/`) plus a concise step-by-step tester onboarding guide (`chrome://extensions` Load Unpacked + Sepolia test-lab walkthrough + how to submit sanitized JSON/HTML bug reports).
