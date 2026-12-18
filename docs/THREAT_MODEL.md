# Threat Model — Approval Lens

## Mainnet RC additions · 2026-12-18

A recognized spender can request persistent access to future balances. An EIP-2612 deadline limits submission, and a long submission window extends the opportunity to establish that allowance. CoW unlimited permits stay high. Proxy attribution is tied to the address actually resolved. Neither registry nor ABI matches establish safety.

A route can contain both decoded grants and opaque execution. Unresolved commands prevent a neutral permission notice. Destination asset and recipient recognition use destination metadata only when the route supplies it. A partial V4 route alone cannot establish same-chain execution or a bridge destination. Address, chain and selector matching cannot rule out proxy upgrades or prove execution.

Optional RPC reads disclose addresses to the configured endpoint. An additional chain check precedes direct allowance reads. The endpoint can still lie and separate latest-state reads are not an atomic snapshot. A failed allowance read does not remove other risk indicators. The five-minute session expiry, payload verification, context invalidation, hard blocks and acknowledgments remain enforced.

## Original beta threat model

> **Scope:** Approval Lens `v0.5.0-beta` (Chrome Manifest V3, EVM / `EIP-1193`, `EIP-6963`, `EIP-5792`, `EIP-712`, `EIP-7702`)
> **Deployment Tier:** **Restricted Closed Beta — Disposable Test Wallets Only** *(not yet an audited production control for high-value mainnet vaults)*
> **Security Philosophy:** Local-first (`0` external network calls by default), non-custodial, fail-closed, misuse-resistant, and transparent about residual uncertainty.

---

## 1. Security Goals

Approval Lens intercepts dApp signing and transaction requests **before** the user's wallet extension prompts for a signature, translating opaque hex and typed-data structures into plain-language consequences (`EN` · `PT-BR` · `ES`) with verifiable evidence:

1. **Explainability over opaque scores:** Surface decoded method calls, target contracts, spenders/operators, chain-scoped token amounts (`MAX_UINT256` / `MAX_UINT160`), `EIP-712` (`Permit`, `Permit2`, `Seaport`, `Blur`, `CoW GPv2Order`), batched `Multicall3` / `EIP-5792` `wallet_sendCalls`, and `EIP-7702` EOA code delegations alongside cited evidence sources.
2. **Honest uncertainty (5 explicit verdicts):** Classify every request into `KNOWN_MALICIOUS`, `HIGH_RISK`, `REVIEW_NEEDED`, `UNDERSTOOD`, or `UNANALYZED`. Never display `"100% Safe"` and explicitly list what was *not* analyzed on every review sheet.
3. **Zero custody & minimal Chrome permissions:** Request only `["storage"]` in `manifest.json`. Never access, store, or transmit private keys, seed phrases, or wallet passwords, and never sign on the user's behalf.
4. **Fail-closed decision enforcement:** Closing the review window, hitting an internal decoder/IPC failure, failing payload hash verification, exceeding popup-storm limits, or losing the bridge must reject the request (`EIP-1193` code `4001`) rather than passing through to the wallet.

---

## 2. Trust Boundaries & Authenticated MV3 Bridge

```text
+-------------------------------------------------------------------------+
| UNTRUSTED: Web Page / dApp + Co-Loaded Wallet Provider ("MAIN" World)   |
|  - Page JS can mutate objects, pollute prototypes, flood window events  |
|  - Approval Lens `inpage.js` runs at `document_start`:                  |
|      1. Captures clean intrinsics (`SafeProxy`, `SafeMap`, `Object.*`)  |
|      2. Deep-clones, `Object.freeze`s & SHA-256 hashes RPC params       |
|      3. Wraps `EIP-6963` + `window.ethereum` (`request`/`sendAsync`/    |
|         `send` 1-arg & 2-arg) and blocks JSON-RPC batch signing arrays  |
+------------------------------------|------------------------------------+
                                     | Private `MessageChannel` (`MessagePort` pair)
                                     | Paired once at `document_start` via 256-bit
                                     | CSPRNG DOM boot secret (erased pre-HTML parse)
                                     | -> 0 runtime `window.postMessage` traffic
                                     v
+-------------------------------------------------------------------------+
| SEMI-TRUSTED BRIDGE: Content Script (`src/content/index.ts`, ISOLATED)  |
|  - Separate V8 heap inaccessible to page JS                             |
|  - Enforces method allowlist, hex ID schema & 300 KB IPC payload cap    |
|  - Automatically re-attaches (`AWAIT_PENDING_DECISION`) if Chrome       |
|    terminates & restarts the MV3 service worker mid-review              |
+------------------------------------|------------------------------------+
                                     | `chrome.runtime.sendMessage`
                                     v
+-------------------------------------------------------------------------+
| TRUSTED CORE: MV3 Service Worker + `chrome-extension://` Review Popup   |
|  - Uses Chrome-verified `sender.origin` & `sender.tab.id`               |
|  - Synchronous pre-`await` `PopupStormLimiter` (1/origin, 3 global,     |
|    8 req / 5s sliding burst cap)                                        |
|  - Recomputes & verifies canonical SHA-256 (`verifyBridgePayloadHash`)  |
|  - Persists pending sessions in `chrome.storage.session` across SW      |
|    restarts & binds `SUBMIT_DECISION` strictly to `chrome.runtime.id`   |
|  - Validates custom RPC URLs (`https:` only, blocks SSRF/private IPs)   |
+-------------------------------------------------------------------------+
```

### Trust Assumptions
* **Trusted:** Chromium extension process isolation, Chrome's `MessageSender` (`sender.id`, `sender.origin`, `sender.tab`), `chrome.storage.session`, the user's wallet extension (`MetaMask`, `Rabby`), and bundled Approval Lens code.
* **Untrusted:** All web pages, iframes, `MAIN`-world scripts after `document_start`, raw JSON-RPC parameters, on-chain token strings (`symbol()`, Sourcify contract names, 4byte selector strings), and user-configured custom RPC responses.

---

## 3. Threats & Implemented Mitigations (`v0.5.0-beta`)

| ID | Threat | Attack Vector | Implemented Mitigation |
|---|---|---|---|
| **T1** | **UI Spoofing / Clickjacking** | Malicious dApp injects DOM overlays to fake an in-page approval modal. | Review UI renders exclusively in an isolated **`chrome-extension://<id>/review.html` popup window** (`chrome.windows.create`), never inside page DOM. `CRITICAL` / `KNOWN_MALICIOUS` verdicts lock *Proceed to wallet* behind an explicit danger-acknowledgment checkbox. |
| **T2** | **TOCTOU Bait-and-Switch & Bridge Drift** | dApp mutates `tx` object properties after calling `ethereum.request(tx)`, or non-JSON fields drift across IPC. | `inpage.ts` deep-clones (`safeClone`), recursively `Object.freeze`s, and SHA-256 fingerprints (`hashRpcPayload`) parameters before inspection. `background.ts` recomputes SHA-256 (`verifyBridgePayloadHash`) and blocks on mismatch; `ALLOW` returns the verified hash, which `inpage.ts` re-verifies before forwarding `safeClone(frozenParams)` to the wallet. |
| **T3** | **`MAIN`-World `ALLOW` Decision Spoofing** | Malicious page script listens on `window` for `INSPECT_REQUEST` and posts a forged `window.postMessage` `{ decision: 'ALLOW', requestId }`. | **Eliminated `window.postMessage` runtime transport:** `inpage.ts` and `content.ts` pair a private **`MessageChannel` (`MessagePort` pair)** at `document_start` using a one-time 256-bit CSPRNG secret synchronously erased from `document.documentElement` before page `<script>` execution and captured via a `#1` capture-phase `stopImmediatePropagation` listener. `0` `requestId`s or decisions ever traverse `window`. |
| **T4** | **Legacy `provider.send` & Batch Array Bypass** | Attacker calls legacy 1-arg `ethereum.send(payloadObj)`, `send(method, params)`, `send(payload, cb)`, `sendAsync`, or smuggles `[eth_sendTransaction]` inside a JSON-RPC batch array. | `wrapProvider` and `patchProviderMethodsInPlace` intercept `request`, `sendAsync`, and all forms of `send` (including 1-arg `send(payloadObj)` without callback). JSON-RPC batch arrays containing any intercepted signing method or malformed entry fail closed (`4001`), while pure read-only batches (`eth_call`) pass through. |
| **T5** | **`EIP-7702` `authorizationList` EOA Takeover** | Type-`0x04` transaction or `wallet_signAuthorization` with `data: '0x'` & `value: '0x0'` delegates EOA code to a drainer contract (often with `chainId: 0` for cross-chain replay) while looking like a `0 ETH` transfer. | Decodes `EIP7702_AUTHORIZATION` across `eth_sendTransaction`, `wallet_sendCalls` sub-calls/capabilities, and `wallet_signAuthorization` / `eth_signAuthorization`. Checks every delegated address against local threat intel and raises `CRITICAL` `EIP7702_EOA_DELEGATION` (plus `CRITICAL` `EIP7702_CROSS_CHAIN_ZERO_ID` when `chainId === 0`), locking *Proceed*. |
| **T6** | **Origin & Cross-Origin Iframe Spoofing** | Embedded malicious `<iframe>` initiates signing inside a trusted parent page, or forges origin fields. | Content scripts run with `"all_frames": true`. `background.ts` derives `origin` strictly from Chrome's `sender.origin` and flags cross-origin embeds (`sender.tab.url` mismatch) as `HIGH` (`CROSS_ORIGIN_IFRAME`). |
| **T7** | **Cross-Chain Reputation Spoofing & `Permit2` Expiry Confusion** | Testnet/L2 payload references a Mainnet token address (`0xA0b8…eB48` on Sepolia), or sets a 30-minute `Permit2` `sigDeadline` to disguise a permanent `MAX_UINT48` `details.expiration`. | Every `knownContracts` entry in `reputation.json` is strictly scoped by `chainIds`; wrong-chain matches withhold trust badges/decimals and emit `KNOWN_CONTRACT_CHAIN_MISMATCH` (`MEDIUM`). `Permit2` uses `details.expiration` as primary allowance deadline, and past timestamps raise `PERMISSION_ALREADY_EXPIRED` (`MEDIUM`) without downgrading `HIGH_RISK` / `KNOWN_MALICIOUS` verdicts. |
| **T8** | **Popup-Storm & Oversized Payload DoS** | Malicious dApp fires `Promise.all` parallel requests or a tight `while(true)` retry loop to flood OS popup windows, or sends multi-megabyte JSON params. | `PopupStormLimiter` reserves slots **synchronously before the first `await`** (`1` concurrent/origin, `3` global, `8` requests per `5,000 ms` sliding burst window, duplicate `requestId` rejection). Serialized `params` exceeding `300 KB` (`MAX_IPC_PAYLOAD_CHARS`) are rejected fail-closed in both `content.ts` and `background.ts`. |
| **T9** | **MV3 Service Worker Termination Mid-Review** | Chrome terminates `background.js` while the user is reading `review.html`, orphaning in-memory `pendingMap` callbacks or `windows.onRemoved`. | `review.html` maintains an auto-reconnecting `approval-lens-review-keepalive` port (`15s` `PING`/`PONG`). `PendingSessionStore` persists session state (`PENDING`/`RESOLVED`, `windowId`, `senderOrigin`, `tabId`, `payloadHash`) in `chrome.storage.session`. If `background.js` stops, `content.ts` reconnects via `AWAIT_PENDING_DECISION` (origin- and tab-bound), checking `chrome.windows.get(windowId)` so closed windows fail closed immediately and active user clicks complete cleanly. |
| **T10** | **Custom RPC SSRF, Cleartext MITM & Decimals Spoofing** | Malicious/misconfigured `customRpcUrl` points to `http://` (MITM), `localhost`, RFC-1918 LAN IPs, or `169.254.169.254` (cloud IMDS), or returns malformed `eth_getCode` (`"error"`) / spoofed `decimals=36` on `USDC`. | `validateCustomRpcUrl` (enforced in `UPDATE_SETTINGS`, `popup.html`, and `fetchOnChainContext`) requires `https://`, rejects embedded credentials, and blocks `localhost`, loopback, link-local, metadata, CGNAT, RFC-1918 IPv4/IPv6, and integer-encoded IP literals. `eth_getCode` requires valid even-length hex bytecode; external bodies are capped at `512 KB`; pinned local `knownContracts` decimals/symbols cannot be overwritten by custom RPC responses. |
| **T11** | **Extension XSS, Unicode BiDi Spoofing & Report Injection** | Malicious token `symbol()` or contract name contains `<script>` tags or Unicode Right-to-Left Override (`\u202E`) control chars. | Strict MV3 CSP (`script-src 'self'; object-src 'none'; base-uri 'none'`), React text escaping, `sanitizeExternalText` stripping ASCII/C1 control and Unicode BiDi formatting chars (`\u202A–\u202E`, `\u2066–\u2069`), and `escapeHtml` in exported HTML reports. |
| **T12** | **Nested Batch & `EIP-5792` `wallet_sendCalls` Masking** | Drainer hides an unlimited `approve` behind a `0 ETH` first sub-call in `wallet_sendCalls` or deeply nested `multicall` / `Multicall3`. | `decodeCalldata` and `decodeWalletSendCalls` unpack batches up to depth `3` (`25` sub-calls, `256 KB` hex limit), inspect `primarySubTarget` for proxy resolution, and evaluate risk rules across the flattened action tree. |
| **T13** | **`EIP-6963` Re-Dispatch Stack Overflow** | dApp wallet SDKs (e.g. Reown AppKit) re-emit fresh `CustomEvent('eip6963:announceProvider')` carrying our already-wrapped provider. | Identity short-circuit (`detail.provider === wrapped`) plus `announceDispatchDepth` re-entrancy guard prevent infinite dispatch recursion. |
| **T14** | **Privacy Leakage in Shared Reports** | Exported forensic reports leak the user's full wallet address or dApp URL session tokens. | `buildSanitizedReport` redacts `decoded.owner` (`0x1234...abcd (redacted)`) and strips URL query parameters and fragments by default. |
| **T15** | **`CAIP-348` / MetaMask Multichain SDK & Stream Bypass** | dApps using `@metamask/sdk` / `@metamask/connect-evm` (such as official Uniswap) bypass `window.ethereum` and `EIP-6963` via `chrome.runtime.connect(mmId)` (`caip-348`) or `window.postMessage` (`metamask-contentscript`), invoking `wallet_invokeMethod({ scope, request })`. | `inpage.ts` + `multichainTransport.ts` hook `chrome.runtime.connect`, `chrome.runtime.sendMessage`, and `window.postMessage` (`metamask-multichain-provider` and unapproved `metamask-provider` frames) at `document_start`, unwrap `wallet_invokeMethod` onto the standard isolated `MessageChannel` inspection flow with TOCTOU cloning/freezing, issue single-use `canonicalJson` credits for already-approved `wrapProvider` forwards, and synthesize `4001` rejections on `BLOCK`. |

---

## 4. Residual Risks & Explicit Limitations (Closed Beta `v0.5.0-beta`)

Approval Lens prioritizes honest disclosure over exaggerated security claims. Users and reviewers must account for these structural limitations:

1. **Shared `MAIN`-World Trust Boundary (Architectural Property of Browser Extensions):**
   * `EIP-1193`, `EIP-6963`, and MetaMask's `CAIP-348` (`chrome.runtime.connect`) / `window.postMessage` (`metamask-contentscript`) transports execute inside or originate from the web page's `MAIN` JavaScript world. Approval Lens runs at `document_start`, captures clean JS intrinsics before page scripts run, pairs an isolated `MessageChannel`, wraps `window.ethereum` + `eip6963:announceProvider`, hooks `chrome.runtime.connect` / `sendMessage` and `window.postMessage` (`metamask-multichain-provider` & unapproved `metamask-provider` calls), and gates forwarded `wrapProvider` traffic via single-use canonical-payload credits. However, any hypothetical third-party wallet using an unrelated proprietary protocol without `EIP-1193`/`EIP-6963`/`caip-348` falls outside hook coverage *(the underlying wallet extension still prompts directly)*.
2. **No Full EVM State Simulation or Bytecode Decompilation:**
   * Approval Lens decodes ABI calldata, `EIP-712` schemas, `EIP-7702` tuples, and optional read-only contract slots (`eth_getCode`, `eth_getStorageAt`, `allowance`, `Sourcify v2`), but does **not** fork-simulate arbitrary EVM execution or detect hidden rug-pull logic inside verified custom functions.
3. **Wallet-Internal Operations Are Outside Our Interception Boundary:**
   * Operations generated internally inside a wallet extension's own UI or confirmation pipeline — including built-in wallet Swaps and wallet-initiated **Smart Account (`EIP-7702`) upgrades** triggered internally when a wallet processes an already-approved `wallet_sendCalls` batch (e.g., MetaMask `"Switching to Smart account"` / `< 1 of 2 >` internal confirmation queue items) — do not originate from the dApp-to-provider RPC boundary and cannot be inspected or intercepted separately by Approval Lens.
4. **DNS Rebinding on Attacker-Controlled HTTPS Domains:**
   * `validateCustomRpcUrl` blocks non-HTTPS schemes, `localhost`, and private/loopback/metadata IP literals, but Chrome's Web `fetch` API does not expose post-DNS resolved IPs to MV3 service workers prior to connection if a user manually configures an attacker-controlled HTTPS domain with a validly trusted TLS certificate that DNS-rebinds to an internal IP.
5. **Static Offline Threat Intelligence Snapshot:**
   * Zero-day phishing domains and freshly deployed drainer addresses not yet in `reputation.json` / `community-domains.json` will not trigger `KNOWN_MALICIOUS` (though structural rules like `UNLIMITED_ERC20_APPROVAL`, `EOA_SPENDER_DETECTED`, `SEAPORT_ZERO_CONSIDERATION_DRAIN`, `COW_ZERO_BUY_DRAIN`, and `EIP7702_EOA_DELEGATION` still flag dangerous permission shapes independently of blocklists).
