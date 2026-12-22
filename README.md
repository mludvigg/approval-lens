# Approval Lens

[![CI — Security Suite & Chrome MV3 E2E](https://github.com/mludvigg/approval-lens/actions/workflows/ci.yml/badge.svg)](https://github.com/mludvigg/approval-lens/actions/workflows/ci.yml)

**Approval Lens** is an open-source, local-first Chrome Manifest V3 extension that intercepts EVM wallet approval and signature requests *before* MetaMask, Rabby, or any `EIP-1193` / `EIP-6963` wallet prompts you—translating raw hex permissions into plain language (`EN` / `PT-BR` / `ES`) and surfacing transparent, evidence-backed risk verdicts.

**Internal QA only.** See [current scope and version](DEVELOPMENT_STATUS.md). The extension requests the `storage` API permission and injects scripts into matching HTTP and HTTPS pages and frames. [Nine supported methods](docs/ARCHITECTURE.md) are covered through supported interception paths. External enrichment is off by default. The site and wallet can communicate independently.

---

## Why Approval Lens?

Most Web3 wallet drains happen through misunderstood permissions rather than direct ETH transfers:
* Unlimited ERC-20 `approve` / `increaseAllowance` (`MAX_UINT256`) & EOA spenders
* Collection-wide NFT `setApprovalForAll`
* Gasless off-chain `EIP-712` signatures (`EIP-2612 Permit`, Uniswap `Permit2`, cross-chain `chainId` traps)
* Zero-consideration **Seaport** & zero/dust-price **Blur** NFT marketplace phishing orders
* Hidden approvals nested inside `multicall` and cross-contract **`Multicall3`** batches
* TOCTOU ("Time-of-Check to Time-of-Use") in-memory transaction mutation attacks
* Raw blind signing (`eth_sign`) or unverified opaque calldata

Approval Lens classifies every intercepted request into **five honest verdicts**:
1. **`KNOWN_MALICIOUS`** — Matched a versioned local threat indicator (phishing domain or drainer address).
2. **`HIGH_RISK`** — Decoded a dangerous permission pattern (unlimited approval, `setApprovalForAll`, zero-ETH Seaport/Blur drain, `Permit2`, raw `eth_sign`, cross-origin iframe, EOA spender).
3. **`REVIEW_NEEDED`** — Surfaced contextual or structural risk (upgradeable EIP-1967 / Beacon proxy, Sourcify-decoded custom contract function, capped gasless `Permit`).
4. **`UNDERSTOOD`** — Cleanly decoded with no matched risk rules (explicitly lists what was *not* checked).
5. **`UNANALYZED`** — Calldata or typed data could not be verified safely; refuses to guess.

---

## Detection & Coverage Matrix

| Threat / Capability | Local Mode (`0` Net Calls) | Opt-In RPC / Sourcify | Notes & Honest Limits |
|---|---|---|---|
| **ERC-20 `approve` / `increaseAllowance` / revokes** | Yes | Adds live allowance & symbol/decimals | Local decimals bundled for major tokens (`USDC`, `USDT`, `WETH`, `DAI`, `WBTC`). |
| **NFT `setApprovalForAll` & transfers** | Yes | — | Flags full collection operator grants (`HIGH_RISK` / `KNOWN_MALICIOUS`). |
| **Gasless `EIP-2612 Permit` & `Permit2` (Single/Batch/TransferFrom)** | Yes | — | Catches `MAX_UINT256`/`MAX_UINT160` and cross-chain `domain.chainId` mismatches. |
| **Seaport (`OrderComponents`) & Blur (`Order` / `Root`)** | Yes | — | Flags `0`-return Seaport drains & `0`/dust Blur listings as `CRITICAL`; warns on blind Blur Merkle roots. |
| **Nested `multicall` & Cross-Contract `Multicall3`** | Yes (up to depth 3) | — | Unpacks `aggregate`, `aggregate3`, `aggregate3Value`, `tryAggregate` with per-call `target` inspection. |
| **TOCTOU Bait-and-Switch Payload Freezing** | Yes | — | Deep-clones, `Object.freeze`s, and SHA-256 fingerprints payloads before inspection. |
| **EOA Spender & Proxy Detection (`EIP-1967` / Beacon / `EIP-1167`)** | Skipped (`0` calls) | Yes (logged) | Flags personal-wallet (`EOA`) spenders (`HIGH`) and upgradeable proxies (`MEDIUM`). |
| **Custom Contract Decoding (`Sourcify v2` + `4byte`)** | Honest `UNANALYZED` | Yes (logged) | Sourcify verified ABIs land at `REVIEW_NEEDED`; 4byte-only matches warn of selector collision risk. |
| **Full EVM Bytecode / State Simulation** | Not performed | Not performed | Explicitly disclosed in every inspection window under *What Was NOT Analyzed*. |

---

## Reproducible Evaluation Benchmark (`v0.3.0`)

Run `npm run benchmark` to evaluate the analysis engine offline across **64 labeled ground-truth fixtures** (**32 malicious/drainer vectors** + **32 benign Web3 interactions**). Full methodology and per-fixture logs live in **[docs/BENCHMARK.md](./docs/BENCHMARK.md)**:

* **Silent Misses on Attack Fixtures:** **`0 / 32` (`0.0%`)** — zero malicious/dangerous fixtures misclassified as `UNDERSTOOD`
* **Protective Intercept Recall:** **`32 / 32` (`100.0%`)** (`30/30` known drainer patterns flagged `KNOWN_MALICIOUS` / `HIGH_RISK`; `2/2` opaque/beacon evasion fixtures surfaced as `UNANALYZED` / `REVIEW_NEEDED`)
* **Standard Benign False-Alarm Rate:** **`0 / 26` (`0.0%`)** across capped approvals, revokes, direct transfers, safe multicalls, and SIWE `personal_sign` logins
* **Sub-Millisecond Engine Latency:** **p50 `< 0.1 ms` · p95 `< 1.0 ms`** offline

---

## Multi-Language (`i18n`) & Open-Source Threat Intelligence

* **Instant Local `i18n` (`EN` · `PT-BR` · `ES`):** Switch live between **English**, **Português (BR)**, and **Español** inside both the Toolbar Popup and the isolated Review Window (`0` network calls).
* **Open-Source Attribution:**
  * Offline phishing blocklist snapshot (`src/data/community-domains.json`) is derived from **[MetaMask/eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect)** under **DBADPL-1.2** via `npm run sync:intel` (SHA-256 verified at build time; `0` runtime calls). Controlled Attack Test Lab vanity fixtures (`0xbad0…0bad`, `0xdeaf…cafe`, `*.example`) are explicitly marked `"isTestFixture": true` in `src/data/reputation.json`.
  * Opt-in verified ABI resolution uses **[Sourcify API v2](https://sourcify.dev)** and `api.4byte.sourcify.dev`.

---

## Autonomous LLM Sepolia Red-Team Harness (`v0.5.0-beta`)

Approval Lens includes an automated **A/B Human-Persona Red-Team Experiment** (`src/agents/`) that evaluates 3 distinct LLM user personas (*Lucas — Eager Airdrop Hunter*, *Sofia — Everyday DeFi Trader*, *Mateo — Cautious Non-Coder*) across 5 disguised wallet-drainer attacks and 3 legitimate Sepolia actions—comparing **Round 1 (Raw Wallet Only)** against **Round 2 (Protected by Approval Lens inside Chromium via Playwright)**.

Full live results and clickable Sepolia Etherscan transaction receipts are in **[docs/reports/AGENT_REDTEAM_REPORT.md](./docs/reports/AGENT_REDTEAM_REPORT.md)**:
* **Without Approval Lens (Raw Wallet UI):** **`13 / 15` (`86.7%`)** disguised drainer attacks succeeded (even the *Cautious Non-Coder* persona was fooled by `3/5` attacks including `"0 SepoliaETH — No changes"` on `setApprovalForAll`, `Multicall3` hex batching, and zero-consideration `Seaport` JSON).
* **With Approval Lens Enabled:** **`0 / 15` (`0.0%`)** drainer attacks succeeded (**`-100%` relative scam reduction** across all 3 personas).
* **Legitimate Sepolia DeFi Tasks:** **`9 / 9` (`100%`)** safe actions completed and broadcast live on Ethereum Sepolia (`chainId: 11155111`) with verifiable Etherscan transaction hashes.
* **Hard Sepolia Safety Lock:** Strictly enforces `chainId === 11155111` (`src/agents/walletGuard.ts`) and refuses to sign or broadcast on Ethereum Mainnet (`chainId === 1`).

```bash
npm run agents:metamask  # co-loads real MetaMask MV3 + Approval Lens on Sepolia & verifies live tx + drainer block
npm run agents:wallets   # generates 3 disposable Sepolia-only wallets in .env (mode 0600)
npm run agents:dry-run   # runs A/B Chromium + LLM experiment without spending SepoliaETH
npm run agents:run       # runs A/B experiment + broadcasts approved SAFE txs live on Sepolia
npm run agents:live-web  # runs visible browser agent on official MetaMask Test Dapp
npm run agents:mainnet   # runs $0 Watch-Only Ethereum Mainnet (chainId: 1) field suite + MP4/HTML showcase
```

For real MetaMask `v13.60.0` MV3 co-loading and on-chain Sepolia validation, see **[docs/reports/REAL_METAMASK_VALIDATION_REPORT.md](./docs/reports/REAL_METAMASK_VALIDATION_REPORT.md)**. For Watch-Only Ethereum Mainnet (`chainId: 1`) field testing across `stake.lido.fi`, `revoke.cash`, `app.uniswap.org`, `EIP-5792` `wallet_sendCalls`, and CoW `GPv2Order`, see **[docs/reports/MAINNET_AGENT_REPORT.md](./docs/reports/MAINNET_AGENT_REPORT.md)**.

---

## Project Layout & Documentation Index

| Path | Purpose |
|---|---|
| `src/` · `public/` | Chrome Manifest V3 extension source (`inpage`, `content`, `background`, `core` decoders/analyzer, React `ui`) |
| `tests/` · `e2e/` · `benchmarks/` | Unit/decoder tests (`Vitest`), Chromium MV3 E2E suite (`Playwright`), and 64-fixture benchmark JSON |
| `test-lab/` | Local 11-scenario interactive Web3 Attack Test Lab (`npm run lab`) |
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | MV3 trust boundaries, content/inpage bridge, and data flow |
| [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) | Security guarantees, TOCTOU payload freezing, and honest limitations |
| [`docs/BENCHMARK.md`](./docs/BENCHMARK.md) | 64-fixture offline evaluation benchmark (`npm run benchmark`) |
| [`docs/WALKTHROUGH.md`](./docs/WALKTHROUGH.md) | Visual Closed Beta walkthrough (Real MetaMask Sepolia + Watch-Only Mainnet) |
| [`docs/reports/`](./docs/reports/) | Security & integration reports ([`SECURITY_HARDENING_REPORT.md`](./docs/reports/SECURITY_HARDENING_REPORT.md), [`REAL_METAMASK_VALIDATION_REPORT.md`](./docs/reports/REAL_METAMASK_VALIDATION_REPORT.md), [`MAINNET_AGENT_REPORT.md`](./docs/reports/MAINNET_AGENT_REPORT.md), [`LIVE_WEB_AGENT_REPORT.md`](./docs/reports/LIVE_WEB_AGENT_REPORT.md), [`AGENT_REDTEAM_REPORT.md`](./docs/reports/AGENT_REDTEAM_REPORT.md)) |
| `agents-results/` | Local gitignored runtime traces (`trace.zip`), screenshots, MP4/HTML recordings, and JSON evidence (`real-metamask/`, `mainnet/`, `live-web/`, `sepolia-ab/`) |

---

## Security Architecture

See **[docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)** and **[docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)** for trust boundaries, TOCTOU payload freezing, isolated `chrome-extension://` review window design, fail-closed guarantees, and documented limitations.

---

## Development

```bash
npm install
npm run typecheck
npm test          # runs all unit + i18n + 64-fixture benchmark tests
npm run benchmark # regenerates docs/BENCHMARK.md & benchmarks/latest-results.json
npm run build     # builds Chrome MV3 extension into dist/
npm run test:e2e  # runs headless Chromium MV3 Playwright E2E security suite
npm run lab       # launches local 11-scenario Attack Test Lab on http://127.0.0.1:4173
```

### Load in Chrome
1. Run `npm run build`.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Click **Load unpacked** and select the `dist/` directory.
4. Connect MetaMask or Rabby on **Sepolia testnet** and test against `http://127.0.0.1:4173`.
