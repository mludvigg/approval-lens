# Architecture — Approval Lens

## Internal QA after round 3 · 2026-12-22 · #9a806c86

The [Mainnet manifest template](../public/manifest.json) requests the `storage` API permission. Its content script matches also give it broad site coverage. At `document_start` the provider wrapper runs in MAIN and the bridge runs in ISOLATED on matching HTTP and HTTPS pages, including matching frames (`all_frames`). Browser rules and site access settings still apply. The [protocol](../src/shared/protocol.ts) selects nine methods.

| Request | Methods |
|---|---|
| Transactions and batches | `eth_sendTransaction`, `wallet_sendCalls` |
| Authorizations | `wallet_signAuthorization`, `eth_signAuthorization` |
| Typed signatures | `eth_signTypedData_v4`, `eth_signTypedData_v3`, `eth_signTypedData` |
| Other signatures | `personal_sign`, `eth_sign` |

The wrapper captures method, normalized parameters and legacy correlation fields before awaiting wallet context. It hashes the method and parameters together. It rechecks account and network before forwarding the reviewed values once. Correlation fields are outside that digest. Unsupported signing batches and unrepresentable payloads fail closed. Users can pause inspection. Wallet-internal actions and unsupported transports can fall outside the interception path.

The extension defaults to local analysis. Wallet calls for account and chain context and the site's own traffic are separate from optional extension RPC and ABI lookups. Check the per-request log for attempted, skipped and cached reads. The worker requests `TRUSTED_CONTEXTS` for local storage before using settings. Only the toolbar popup receives the custom endpoint in settings responses and may change protection or lookup preferences. Review pages receive locale, theme, onboarding and lookup flags. Trusted extension pages still share the browser's extension privilege boundary.

A live review holds its request in session storage. On resolution, raw parameters are discarded. A decision awaiting reconnection retains the original creation time, origin, tab, frame, document when supplied by Chrome, decision and reason or approval hash. The worker serializes consumption by request ID. The original five-minute deadline never resets. Cleanup runs on worker start, new inspections, pending lists and history clearing. A suspended worker may leave expired metadata until the next cleanup. Clearing history leaves active requests and fresh decisions intact. The separate 30-entry session history retains interpreted evidence and can identify accounts. New personal and generic typed-message history entries also omit free text.

## Mainnet RC inspection model · 2026-12-18

Each intercepted request has its own frozen payload. Static decoding, registry identity, RPC observations, external ABI matches and unverified selector hints have independent provenance. `assessment` separates exposure, counterparty and confidence. A partially decoded call cannot qualify for `PERMISSION_NOTICE`. No component simulates execution.

- An EIP-2612 signature carries `sigDeadline`. The ERC-20 allowance it could establish has no time limit in this schema. Permit2 AllowanceTransfer uses `deadline` for allowance expiration and a separate `sigDeadline`. SignatureTransfer is nonce-bound. Normal router pulls consume an existing allowance.
- Direct allowance reads require opt-in, a matching network response and an owner, token and spender for the same operation. An unavailable response stays unavailable. Batch state is never assembled from unrelated steps. Registry metadata takes precedence over RPC token metadata.
- `submit(address)` is scoped to the [Ethereum stETH proxy](https://docs.lido.fi/deployed-contracts/) and the [published Lido ABI](https://docs.lido.fi/contracts/lido/#submit). The local registry snapshot is `2026.12.18-mainnet-v4`.
- Router deployments are scoped by [Ethereum](https://github.com/Uniswap/universal-router/blob/main/deploy-addresses/mainnet.json) and [Arbitrum](https://github.com/Uniswap/universal-router/blob/main/deploy-addresses/arbitrum.json). For the latter's v2.1.2, [Sourcify match 51204064](https://sourcify.dev/server/v2/contract/42161/0x2d01411773c8C24805306E89A41F7855C3c4Fe65?fields=sources,matchId) supplies `Commands.sol`, `IUniversalRouter.AcrossV4DepositV3Params` and `ChainedActions.sol`. Command `0x40` carries a single dynamic tuple. Destination asset metadata uses the declared destination chain. The request alone cannot establish delivery or the router balance.
- Reference material is used during development. Enabling RPC or ABI lookup does not imply both ran. The network log records completed, failed, skipped and cached work.

## Original beta architecture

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
    Inpage->>Inpage: Snapshot method, params and correlation, then hash method and params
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
        Inpage->>Wallet: Forward reviewed method and parameters
        Wallet-->>DApp: Independent wallet response or rejection
    end
```

---

## 2. Runtime Components

### 2.1 `MAIN`-World Provider Interceptor ([src/inpage/index.ts](../src/inpage/index.ts))
* **Early Intrinsic Capture:** Runs at `document_start` (`all_frames: true`) and captures clean references to `Proxy`, `WeakMap`, `Map`, `Promise`, `Object.freeze`, `Object.defineProperty`, `Event.prototype.stopImmediatePropagation`, and `MessagePort.prototype.postMessage` before untrusted page `<script>` tags execute.
* **Multi-Standard Provider Coverage:**
  * Wraps `EIP-6963` (`eip6963:announceProvider`) announcements with recursion/re-dispatch protection and triggers `eip6963:requestProvider` for wallets loaded earlier at `document_start`.
  * Wraps `window.ethereum` via getter/setter hook (`ensureWindowEthereumWrapped`) and falls back to `patchProviderMethodsInPlace` when a co-loaded wallet defines `window.ethereum` with `configurable: false`.
  * Intercepts `provider.request`, `provider.sendAsync`, and legacy `provider.send` (2-arg `(method, params)`, 2-arg `(payload, cb)`, and 1-arg `send(payload)`), while blocking JSON-RPC batch arrays that smuggle signing methods.
* **Intercepted Methods ([src/shared/protocol.ts](../src/shared/protocol.ts)):**
  `eth_sendTransaction`, `wallet_sendCalls` (`EIP-5792`), `wallet_signAuthorization` & `eth_signAuthorization` (`EIP-7702`), `eth_signTypedData_v4`, `eth_signTypedData_v3`, `eth_signTypedData`, `personal_sign`, and `eth_sign`.
* **Authenticated Private Transport:** Pairs a dedicated `MessageChannel` (`MessagePort`) with `content.js` at `document_start` via a one-time 256-bit CSPRNG DOM attribute (`data-al-bridge-boot`, synchronously deleted prior to HTML parsing) so runtime requests and `ALLOW` decisions never touch `window.postMessage`.

### 2.2 `ISOLATED`-World Content Bridge ([src/content/index.ts](../src/content/index.ts))
* Validates incoming `MessagePort` envelopes (hex `requestId`, method allowlist, 64-char SHA-256 `payloadHash`, and `300 KB` serialized parameter limit).
* Forwards requests to `background.js` via `chrome.runtime.sendMessage`.
* **MV3 Service-Worker Recovery:** If Chrome forcefully terminates `background.js` while `review.html` is open, `content.js` automatically reconnects via `AWAIT_PENDING_DECISION` so the active user review session completes without dropping or failing open.

### 2.3 MV3 Background Orchestrator & Security Guards ([src/background/index.ts](../src/background/index.ts), [src/background/securityGuards.ts](../src/background/securityGuards.ts))
* **`PopupStormLimiter`:** Synchronously reserves concurrency and sliding-window rate slots before the first `await` (`1` active popup per origin, `3` global across tabs, max `8` requests per `5,000 ms` per origin, duplicate `requestId` rejection).
* **`verifyBridgePayloadHash`:** Recomputes canonical SHA-256 in the trusted worker and fails closed if it differs from the `inpage` digest; binds `ALLOW` responses to the verified digest.
* **`PendingSessionStore` (`chrome.storage.session`):** Persists pending and resolved inspection sessions keyed by `pending:<requestId>` (bound to Chrome-verified `sender.origin` and `sender.tab.id`) so `SUBMIT_DECISION`, `AWAIT_PENDING_DECISION`, and `chrome.windows.onRemoved` survive cold MV3 service-worker restarts.
* **Strict Sender Authorization:** Accepts `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` strictly from `sender.id === chrome.runtime.id`.

### 2.4 Pure Core Analysis Engine (`src/core/`)
Zero Chrome API dependencies — 100% deterministic and unit-tested in Vitest:
* **[analyzer.ts](../src/core/analyzer.ts):** Orchestrates decoding, chain-scoped reputation checks, risk findings, opt-in RPC/Sourcify enrichment, pinned token metadata protection, and honest 5-tier verdict computation.
* **`decoders/`:**
  * [calldata.ts](../src/core/decoders/calldata.ts) — ERC-20 (`approve`, `increaseAllowance`, `decreaseAllowance`, `transfer`, `transferFrom`), ERC-721/1155 (`setApprovalForAll`, `safeTransferFrom`), on-chain `Permit2.approve`, recursive `multicall` & `Multicall3` (`aggregate`, `aggregate3`, `aggregate3Value`, `tryAggregate`), `EIP-5792` `wallet_sendCalls`, and `EIP-7702` (`type: 0x04` / `authorizationList`) EOA code delegations.
  * [typedData.ts](../src/core/decoders/typedData.ts) — `EIP-2612 Permit`, `Permit2` (`PermitSingle` using `details.expiration`, `PermitBatch`, `PermitTransferFrom`), `Seaport` (`OrderComponents`), `Blur` (`Order` & `Root`), and `CoW Protocol` (`GPv2Order`).
  * [messages.ts](../src/core/decoders/messages.ts) — UTF-8 / SIWE `personal_sign` and raw 32-byte `eth_sign` blind signatures.
* **[reputation.ts](../src/core/reputation.ts) & `src/data/`:** Chain-ID-scoped known contract registry (`reputation.json`) and SHA-256-verified offline phishing domain snapshot (`community-domains.json`, derived from `MetaMask/eth-phishing-detect`).
* **[rpc.ts](../src/core/rpc.ts) & [abiLookup.ts](../src/core/abiLookup.ts):** Opt-in read-only JSON-RPC enrichment (`symbol`, `decimals`, `allowance`, EOA `eth_getCode`, and `EIP-1967` / Beacon / `EIP-1167` / ZeppelinOS / Aragon `implementation()` proxy resolution) and Sourcify v2 / 4byte lookup — protected by `validateCustomRpcUrl` (`https:` only, SSRF/private-IP blocking), `512 KB` response caps, and Unicode BiDi/control sanitization.
* **[format.ts](../src/core/format.ts), [i18n.ts](../src/core/i18n.ts), & [report.ts](../src/core/report.ts):** Plain-language consequence formatting across `EN` / `PT-BR` / `ES`, expired-deadline labeling, and redacted JSON/HTML audit exports.

### 2.5 Extension UI (`src/ui/`)
* **[review/main.tsx](../src/ui/review/main.tsx):** Isolated pre-signature inspection window with split-contrast anti-poisoning address rendering, mandatory `CRITICAL` danger-acknowledgment lock, transparent *Network & Privacy Audit* + *What Was NOT Analyzed* disclosures, live locale/theme switching, and auto-reconnecting SW keepalive port.
* **[popup/main.tsx](../src/ui/popup/main.tsx):** Toolbar status control, Local-Only vs. opt-in RPC/Sourcify toggles, validated HTTPS custom RPC configuration, and session history with sanitized JSON/HTML export.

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
