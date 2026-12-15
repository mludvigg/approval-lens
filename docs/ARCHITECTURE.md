# Architecture — Approval Lens (`v0.5.0-beta`)

Approval Lens is a local-first Chrome Manifest V3 security extension that intercepts EVM wallet signing and transaction requests across `EIP-1193` and `EIP-6963` providers before they reach the user's wallet.

---

## 1. End-to-End Request Lifecycle

```mermaid
sequenceDiagram
    participant DApp as Web Page / dApp (MAIN)
    participant Inpage as inpage.js (MAIN, document_start)
    participant Content as content.js (ISOLATED, document_start)
    participant BG as background.js (MV3 Service Worker)
    participant Review as review.html (Isolated Extension Window)
    participant Wallet as Real Wallet (MetaMask / Rabby)

    Note over Inpage,Content: document_start: 256-bit boot secret pairs private MessageChannel (0 runtime window.postMessage)
    DApp->>Inpage: provider.request / sendAsync / send (9 intercepted RPC methods)
    Inpage->>Inpage: Deep-clone + Object.freeze(params) + SHA-256 hashRpcPayload
    Inpage->>Content: INSPECT_REQUEST (over private MessagePort)
    Content->>Content: Validate method, hex requestId & <= 300 KB payload cap
    Content->>BG: chrome.runtime.sendMessage(INSPECT_REQUEST)
    BG->>BG: Synchronous PopupStormLimiter.tryAcquire(sender.origin)
    BG->>BG: Recompute & verify SHA-256 + analyzeRequest()
    BG->>BG: Persist PENDING session in chrome.storage.session
    BG->>Review: chrome.windows.create(review.html?id=requestId)
    Review-->>BG: Keepalive port (15s PING/PONG, auto-reconnect on SW restart)
    alt User clicks Block or closes window (or error/timeout)
        Review->>BG: SUBMIT_DECISION(BLOCK) / windows.onRemoved
        BG-->>Content: DECIDED: BLOCK
        Content-->>Inpage: INSPECT_DECISION(BLOCK) over private MessagePort
        Inpage-->>DApp: Reject with EIP-1193 Error (code 4001)
    else User reviews & clicks Proceed (after CRITICAL checkbox if required)
        Review->>BG: SUBMIT_DECISION(ALLOW) (verified sender.id === runtime.id)
        BG-->>Content: DECIDED: ALLOW + verifiedPayloadHash
        Content-->>Inpage: INSPECT_DECISION(ALLOW, verifiedPayloadHash)
        Inpage->>Inpage: Verify verifiedPayloadHash === expectedPayloadHash
        Inpage->>Wallet: Forward safeClone(frozenParams)
        Wallet-->>DApp: User confirms in wallet -> txHash / signature
    end
```

---

## 2. Runtime Components

### 2.1 `MAIN`-World Provider Interceptor ([src/inpage/index.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/inpage/index.ts))
* **Early Intrinsic Capture:** Runs at `document_start` (`all_frames: true`) and captures clean references to `Proxy`, `WeakMap`, `Map`, `Promise`, `Object.freeze`, `Object.defineProperty`, `Event.prototype.stopImmediatePropagation`, and `MessagePort.prototype.postMessage` before untrusted page `<script>` tags execute.
* **Multi-Standard Provider Coverage:**
  * Wraps `EIP-6963` (`eip6963:announceProvider`) announcements with recursion/re-dispatch protection and triggers `eip6963:requestProvider` for wallets loaded earlier at `document_start`.
  * Wraps `window.ethereum` via getter/setter hook (`ensureWindowEthereumWrapped`) and falls back to `patchProviderMethodsInPlace` when a co-loaded wallet defines `window.ethereum` with `configurable: false`.
  * Intercepts `provider.request`, `provider.sendAsync`, and legacy `provider.send` (2-arg `(method, params)`, 2-arg `(payload, cb)`, and 1-arg `send(payload)`), while blocking JSON-RPC batch arrays that smuggle signing methods.
* **Intercepted Methods ([src/shared/protocol.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/shared/protocol.ts)):**
  `eth_sendTransaction`, `wallet_sendCalls` (`EIP-5792`), `wallet_signAuthorization` & `eth_signAuthorization` (`EIP-7702`), `eth_signTypedData_v4`, `eth_signTypedData_v3`, `eth_signTypedData`, `personal_sign`, and `eth_sign`.
* **Authenticated Private Transport:** Pairs a dedicated `MessageChannel` (`MessagePort`) with `content.js` at `document_start` via a one-time 256-bit CSPRNG DOM attribute (`data-al-bridge-boot`, synchronously deleted prior to HTML parsing) so runtime requests and `ALLOW` decisions never touch `window.postMessage`.

### 2.2 `ISOLATED`-World Content Bridge ([src/content/index.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/content/index.ts))
* Validates incoming `MessagePort` envelopes (hex `requestId`, method allowlist, 64-char SHA-256 `payloadHash`, and `300 KB` serialized parameter limit).
* Forwards requests to `background.js` via `chrome.runtime.sendMessage`.
* **MV3 Service-Worker Recovery:** If Chrome forcefully terminates `background.js` while `review.html` is open, `content.js` automatically reconnects via `AWAIT_PENDING_DECISION` so the active user review session completes without dropping or failing open.

### 2.3 MV3 Background Orchestrator & Security Guards ([src/background/index.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/background/index.ts), [src/background/securityGuards.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/background/securityGuards.ts))
* **`PopupStormLimiter`:** Synchronously reserves concurrency and sliding-window rate slots before the first `await` (`1` active popup per origin, `3` global across tabs, max `8` requests per `5,000 ms` per origin, duplicate `requestId` rejection).
* **`verifyBridgePayloadHash`:** Recomputes canonical SHA-256 in the trusted worker and fails closed if it differs from the `inpage` digest; binds `ALLOW` responses to the verified digest.
* **`PendingSessionStore` (`chrome.storage.session`):** Persists pending and resolved inspection sessions keyed by `pending:<requestId>` (bound to Chrome-verified `sender.origin` and `sender.tab.id`) so `SUBMIT_DECISION`, `AWAIT_PENDING_DECISION`, and `chrome.windows.onRemoved` survive cold MV3 service-worker restarts.
* **Strict Sender Authorization:** Accepts `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` strictly from `sender.id === chrome.runtime.id`.

### 2.4 Pure Core Analysis Engine (`src/core/`)
Zero Chrome API dependencies — 100% deterministic and unit-tested in Vitest:
* **[analyzer.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/analyzer.ts):** Orchestrates decoding, chain-scoped reputation checks, risk findings, opt-in RPC/Sourcify enrichment, pinned token metadata protection, and honest 5-tier verdict computation.
* **`decoders/`:**
  * [calldata.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/decoders/calldata.ts) — ERC-20 (`approve`, `increaseAllowance`, `decreaseAllowance`, `transfer`, `transferFrom`), ERC-721/1155 (`setApprovalForAll`, `safeTransferFrom`), on-chain `Permit2.approve`, recursive `multicall` & `Multicall3` (`aggregate`, `aggregate3`, `aggregate3Value`, `tryAggregate`), `EIP-5792` `wallet_sendCalls`, and `EIP-7702` (`type: 0x04` / `authorizationList`) EOA code delegations.
  * [typedData.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/decoders/typedData.ts) — `EIP-2612 Permit`, `Permit2` (`PermitSingle` using `details.expiration`, `PermitBatch`, `PermitTransferFrom`), `Seaport` (`OrderComponents`), `Blur` (`Order` & `Root`), and `CoW Protocol` (`GPv2Order`).
  * [messages.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/decoders/messages.ts) — UTF-8 / SIWE `personal_sign` and raw 32-byte `eth_sign` blind signatures.
* **[reputation.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/reputation.ts) & `src/data/`:** Chain-ID-scoped known contract registry (`reputation.json`) and SHA-256-verified offline phishing domain snapshot (`community-domains.json`, derived from `MetaMask/eth-phishing-detect`).
* **[rpc.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/rpc.ts) & [abiLookup.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/abiLookup.ts):** Opt-in read-only JSON-RPC enrichment (`symbol`, `decimals`, `allowance`, EOA `eth_getCode`, and `EIP-1967` / Beacon / `EIP-1167` / ZeppelinOS / Aragon `implementation()` proxy resolution) and Sourcify v2 / 4byte lookup — protected by `validateCustomRpcUrl` (`https:` only, SSRF/private-IP blocking), `512 KB` response caps, and Unicode BiDi/control sanitization.
* **[format.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/format.ts), [i18n.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/i18n.ts), & [report.ts](file:///Users/mludvig/Downloads/Approval%20Lens/src/core/report.ts):** Plain-language consequence formatting across `EN` / `PT-BR` / `ES`, expired-deadline labeling, and redacted JSON/HTML audit exports.

### 2.5 Extension UI (`src/ui/`)
* **[review/main.tsx](file:///Users/mludvig/Downloads/Approval%20Lens/src/ui/review/main.tsx):** Isolated pre-signature inspection window with split-contrast anti-poisoning address rendering, mandatory `CRITICAL` danger-acknowledgment lock, transparent *Network & Privacy Audit* + *What Was NOT Analyzed* disclosures, live locale/theme switching, and auto-reconnecting SW keepalive port.
* **[popup/main.tsx](file:///Users/mludvig/Downloads/Approval%20Lens/src/ui/popup/main.tsx):** Toolbar status control, Local-Only vs. opt-in RPC/Sourcify toggles, validated HTTPS custom RPC configuration, and session history with sanitized JSON/HTML export.

---

## 3. Repository Structure

```text
Approval Lens/
├── README.md                                  # Overview, benchmarks & quickstart
├── public/
│   ├── manifest.json                          # Chrome Manifest V3 (permissions: ["storage"])
│   └── icons/                                 # Optical Crest brandmarks & extension icons
├── src/
│   ├── inpage/index.ts                        # MAIN-world EIP-1193/6963 wrapper & MessageChannel peer
│   ├── content/index.ts                       # ISOLATED-world bridge & SW-restart recovery
│   ├── background/
│   │   ├── index.ts                           # MV3 service worker orchestrator
│   │   └── securityGuards.ts                  # PopupStormLimiter, PendingSessionStore & hash verifier
│   ├── shared/protocol.ts                     # IPC types, canonical JSON & SHA-256 freezing helpers
│   ├── core/                                  # Pure decoders, analyzer, RPC/Sourcify, i18n & reports
│   ├── data/                                  # Chain-scoped reputation.json & community-domains.json
│   ├── ui/                                    # Toolbar popup & isolated review window (React)
│   ├── benchmark/                             # 64-fixture evaluation corpus & scorer
│   └── agents/                                # Testnet/watch-only validation configs & guardrails
├── tests/                                     # Vitest unit, decoder, i18n & security-hardening suites
├── e2e/extension.spec.ts                      # Playwright Chromium MV3 E2E security suite
├── test-lab/index.html                        # Local 11-scenario interactive Web3 Attack Test Lab
├── scripts/                                   # Build, benchmark, threat-intel sync & MetaMask runners
└── docs/
    ├── ARCHITECTURE.md                        # System architecture & MV3 lifecycle (this document)
    ├── THREAT_MODEL.md                        # Trust boundaries, mitigations & residual risks
    ├── BENCHMARK.md                           # Reproducible 64-fixture scorecard
    ├── WALKTHROUGH.md                         # Visual Closed Beta validation walkthrough
    └── reports/                               # Real MetaMask, Mainnet, Live-Web & Security Hardening reports
```
