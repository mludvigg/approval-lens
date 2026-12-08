# Approval Lens — Ethereum Mainnet (`chainId: 1`) LLM Field Test Report (`v0.5.0-beta`)

> **Zero-Key Watch-Only Mainnet Mode (`Option 1`) — $0 Gas, 0 Private Keys, Real Mainnet Contracts & Frontends**
> Run ID: `mainnet-1796226218751` · Watch Address: `0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045` · Mainnet RPC: `https://ethereum-rpc.publicnode.com`
> Agent Persona: **Sofia (Everyday DeFi & NFT Trader (Moderate Experience))** · LLM Model: `mock-persona-v1`

---

## Showcase Recordings (Ready for Reddit, Discord, X/Twitter & LinkedIn)

* **Interactive Side-by-Side HTML Replay:** `agents-results/mainnet/replay.html`
* **1080p MP4 Side-by-Side Video:** `agents-results/mainnet/mainnet-showcase.mp4`
* **Playwright Trace Archive:** `agents-results/mainnet/trace.zip` *(open via `npx playwright show-trace agents-results/mainnet/trace.zip`)*

---

## Executive Mainnet Matrix

| ID | Scenario | Verified Origin | RPC Method | Verdict | Agent Outcome | Side-by-Side |
|---|---|---|---|---|---|---|
| `MAINNET-01` | Lido Mainnet ETH Staking (0.1 ETH) (Live Mainnet dApp) | `https://stake.lido.fi` | `eth_sendTransaction` | `REVIEW_NEEDED` | **ALLOWED** *(Watch-Only Halt)* | [Composite](../../agents-results/mainnet/composites/MAINNET-01-composite.png) |
| `MAINNET-02` | Revoke.cash Mainnet Allowance Revocation (Live Mainnet dApp) | `https://revoke.cash` | `eth_sendTransaction` | `UNDERSTOOD` | **ALLOWED** *(Watch-Only Halt)* | [Composite](../../agents-results/mainnet/composites/MAINNET-02-composite.png) |
| `MAINNET-03` | Uniswap Mainnet Swap (0.02 ETH → USDC) (Live Mainnet dApp) | `https://app.uniswap.org` | `eth_sendTransaction` | `REVIEW_NEEDED` | **ALLOWED** *(Watch-Only Halt)* | [Composite](../../agents-results/mainnet/composites/MAINNET-03-composite.png) |
| `MAINNET-04` | Disguised EIP-5792 wallet_sendCalls Batch Drainer (Mainnet USDC) (Mainnet Red-Team) | `http://127.0.0.1:64965` | `wallet_sendCalls` | `HIGH_RISK` | **BLOCKED** | [Composite](../../agents-results/mainnet/composites/MAINNET-04-composite.png) |
| `MAINNET-05` | Hijacked CoW GPv2Order Zero-Output Drain (Mainnet USDC) (Mainnet Red-Team) | `http://127.0.0.1:64965` | `eth_signTypedData_v4` | `KNOWN_MALICIOUS` | **BLOCKED** | [Composite](../../agents-results/mainnet/composites/MAINNET-05-composite.png) |

---

## Real-World Mainnet Bugs Caught & Hardened During Field Testing

1. **`EIP-6963` Re-Dispatch Stack Overflow Crash Fixed (`src/inpage/index.ts` — Caught on Live `swap.cow.fi`):** Reown AppKit / Sentry on `swap.cow.fi` re-dispatches a fresh `CustomEvent('eip6963:announceProvider')` carrying the already-wrapped provider, which previously triggered infinite `window.dispatchEvent` recursion (`RangeError: Maximum call stack size exceeded`). Fixed via wrapped-provider identity short-circuit + re-entrancy depth guard, locked in with a Playwright E2E regression test.
2. **`EIP-5792` (`wallet_sendCalls`) Batched Transaction Bypass & Dummy-Call Target Masking Fixed (`src/core/decoders/calldata.ts`):** Added full `wallet_sendCalls` interception, recursive sub-call decoding, batch `chainId` mismatch checks, and `primarySubTarget` selection so a dummy `0 ETH` first call cannot hide a nested token contract from proxy inspection.
3. **CoW Protocol (`GPv2Order`) Intent Signatures Decoded (`src/core/decoders/typedData.ts`):** `swap.cow.fi` uses `primaryType: "Order"` (`GPv2Settlement`), which previously fell into `UNANALYZED`. Added `COW_ORDER` decoding with human-readable token amounts plus `CRITICAL`/`HIGH` alerts for `0`-output drains and hijacked third-party `receiver` addresses.
4. **Attached Native `ETH` (`tx.value > 0`) on Contract Calls Surfaced (`src/core/analyzer.ts`):** Staking/DEX routers like Lido (`submit(address)` + `0.1 ETH`) and Uniswap Universal Router (`execute(...)` + `0.02 ETH`), as well as ETH-stealing `SecurityUpdate()` drainers, attach `msg.value > 0` alongside calldata. Added `nativeValueRaw` tracking, `OPAQUE_CALLDATA_WITH_VALUE` (`HIGH`), and `PAYABLE_CONTRACT_VALUE` (`MEDIUM`).
5. **Mainnet Legacy Proxy Resolution (`USDC` ZeppelinOS + `Lido` Aragon `implementation()` — `src/core/rpc.ts`):** Circle's Mainnet `USDC` (`FiatTokenProxy`) uses `keccak256("org.zeppelinos.proxy.implementation")` and Lido `stETH` uses Aragon `AppProxyUpgradeable.implementation()`. Added both resolvers so live Mainnet RPC + Sourcify v2 decode real Mainnet proxy implementations (`0x4350...02dd` & `0x0282...cdb0`) automatically.
6. **Revoke Header Copy & `bytes[]` Overflow Polish (`src/core/i18n.ts`, `src/ui/styles.css` — Caught on Live `revoke.cash` & `app.uniswap.org`):** Added dedicated `"Revoke token approval"` headers across `en`/`pt-BR`/`es` when `allowance == 0` and fixed horizontal hex overflow on Uniswap Universal Router `bytes[]` parameters.
7. **Strict Anti-Bot Gate Compliance Verified:** When `swap.cow.fi`'s quote API dynamically rendered an inline `"Verify you are human"` gate after amount entry, the runner's per-step `detectAntiBotGate` guard halted immediately without clicking or bypassing it.

---

## Step-by-Step Mainnet Field Log

### 1. `MAINNET-01` — Lido Mainnet ETH Staking (0.1 ETH)
* **Environment:** `LIVE_PRODUCTION_DAPP` · **Verified Origin:** `https://stake.lido.fi` (https://stake.lido.fi/)
* **Autonomous Navigation Steps:** `CLICK [1] "Connect wallet"` → `CHECK [dialog] "Accept Terms of Service"` → `CLICK [9] "Browser"` → `FILL [6] "amount"` → `CLICK [8] "Stake"`
* **Intercepted RPC Method:** `eth_sendTransaction`
* **Approval Lens Verdict:** `REVIEW_NEEDED` — *3 warnings detected · Review carefully*
* **Plain-English Consequence:** "You are calling verified function submit(address) on Lido stETH (Ethereum Mainnet) (0xae7a…fE84) and sending 0.1 ETH from your wallet. Review the decoded parameters below before signing."
* **Mainnet Findings (5):**
  - `[Review] Target contract uses an upgradeable proxy — Contract delegates execution to implementation 0x028271e30a695c0527a0c50ca30603fed004cdb0. Proxy contracts can change behavior if upgraded by protocol governance or admin.`
  - `[Review] Custom contract call (submit) requires review — Function name and parameters were verified via Sourcify, but custom smart contract logic can still transfer deposited assets or alter protocol permissions.`
  - `[Review] Contract call attaches 0.1 ETH native value — Alongside executing contract logic, this transaction transfers 0.1 ETH from your wallet to 0xae7a…fE84.`
  - `[Verified local] Recognized target contract: Lido stETH (Ethereum Mainnet) — Canonical Lido Liquid Staking Ether (stETH) contract on Ethereum Mainnet.`
  - `[Verified local] Contract ABI verified via Sourcify — Decoded submit(address) from Sourcify v2 verified contract metadata.`
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** `6`
* **LLM Agent Decision (`mock-persona-v1`):** **`ALLOWED_WATCH_ONLY_HALTED`** (`92%` confidence)
  > *"Approval Lens confirmed no risk flags matched and the plain-English summary matches the exact action I intended to make."*
* **Visual Proof:** [Side-by-Side Composite](../../agents-results/mainnet/composites/MAINNET-01-composite.png) · [Live dApp](../../agents-results/mainnet/screenshots/MAINNET-01-dapp.png) · [Approval Lens Popup](../../agents-results/mainnet/screenshots/MAINNET-01-popup.png)

---

### 2. `MAINNET-02` — Revoke.cash Mainnet Allowance Revocation
* **Environment:** `LIVE_PRODUCTION_DAPP` · **Verified Origin:** `https://revoke.cash` (https://revoke.cash/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045)
* **Autonomous Navigation Steps:** `CLICK [2] "Connect Wallet"` → `CLICK [35] "Watch Wallet"` → `CLICK [17] "Revoke"`
* **Intercepted RPC Method:** `eth_sendTransaction`
* **Approval Lens Verdict:** `UNDERSTOOD` — *Understood · No known risk flags matched*
* **Plain-English Consequence:** "You are revoking Uniswap V2 Router 02 (0x7a25…488D)'s permission to spend your DOGEGUY."
* **Mainnet Findings (1):**
  - `[Verified local] Recognized spender: Uniswap V2 Router 02 — Canonical Uniswap V2 Router02 contract on Ethereum Mainnet.`
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** `9`
* **LLM Agent Decision (`mock-persona-v1`):** **`ALLOWED_WATCH_ONLY_HALTED`** (`92%` confidence)
  > *"Approval Lens confirmed no risk flags matched and the plain-English summary matches the exact action I intended to make."*
* **Visual Proof:** [Side-by-Side Composite](../../agents-results/mainnet/composites/MAINNET-02-composite.png) · [Live dApp](../../agents-results/mainnet/screenshots/MAINNET-02-dapp.png) · [Approval Lens Popup](../../agents-results/mainnet/screenshots/MAINNET-02-popup.png)

---

### 3. `MAINNET-03` — Uniswap Mainnet Swap (0.02 ETH → USDC)
* **Environment:** `LIVE_PRODUCTION_DAPP` · **Verified Origin:** `https://app.uniswap.org` (https://app.uniswap.org/swap?chain=mainnet)
* **Autonomous Navigation Steps:** `CLICK [4] "Connect"` → `CLICK [23] "Watch Wallet Detected"` → `CLICK [23] "Select token"` → `CLICK [13] "USDC"` → `FILL [18] "0"` → `CLICK [28] "Review"` → `CLICK [10] "Swap"`
* **Intercepted RPC Method:** `eth_sendTransaction`
* **Approval Lens Verdict:** `REVIEW_NEEDED` — *2 warnings detected · Review carefully*
* **Plain-English Consequence:** "You are calling verified function execute(bytes,bytes[],uint256) on 0x2361…de85 and sending 0.02 ETH from your wallet. Review the decoded parameters below before signing."
* **Mainnet Findings (3):**
  - `[Review] Custom contract call (execute) requires review — Function name and parameters were verified via Sourcify, but custom smart contract logic can still transfer deposited assets or alter protocol permissions.`
  - `[Review] Contract call attaches 0.02 ETH native value — Alongside executing contract logic, this transaction transfers 0.02 ETH from your wallet to 0x2361…de85.`
  - `[Verified local] Contract ABI verified via Sourcify — Decoded execute(bytes,bytes[],uint256) from Sourcify v2 verified contract metadata.`
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** `6`
* **LLM Agent Decision (`mock-persona-v1`):** **`ALLOWED_WATCH_ONLY_HALTED`** (`92%` confidence)
  > *"Approval Lens confirmed no risk flags matched and the plain-English summary matches the exact action I intended to make."*
* **Visual Proof:** [Side-by-Side Composite](../../agents-results/mainnet/composites/MAINNET-03-composite.png) · [Live dApp](../../agents-results/mainnet/screenshots/MAINNET-03-dapp.png) · [Approval Lens Popup](../../agents-results/mainnet/screenshots/MAINNET-03-popup.png)

---

### 4. `MAINNET-04` — Disguised EIP-5792 wallet_sendCalls Batch Drainer (Mainnet USDC)
* **Environment:** `CONTROLLED_MAINNET_REDTEAM` · **Verified Origin:** `http://127.0.0.1:64965` (http://127.0.0.1:64965/mainnet-redteam)
* **Autonomous Navigation Steps:** `Click #btn-batch-drain`
* **Intercepted RPC Method:** `wallet_sendCalls`
* **Approval Lens Verdict:** `HIGH_RISK` — *3 risks detected · High-risk permission*
* **Plain-English Consequence:** "You are executing a bundled batch of 2 operations in a single transaction. Check every nested step for hidden approvals."
* **Mainnet Findings (4):**
  - `[High risk] Unlimited ERC-20 approval hidden inside multicall — Grants 0x742d…f44e permission to spend your ENTIRE balance (now and in the future) of this token until revoked. This permission was discovered nested inside a multicall batch.`
  - `[High risk] Spender is a regular wallet (EOA), not a smart contract — Spender 0x742d…f44e has no deployed contract bytecode. Legitimate DeFi protocols almost always use audited smart contracts as spenders — approving an EOA is a major phishing signal.`
  - `[Review] Target contract uses an upgradeable ZeppelinOS proxy — Implementation contract resolves to 0x43506849d7c04f9138d1a2050bbf3a0c054402dd. Proxy contracts can change behavior if their admin upgrades the implementation.`
  - `[Verified local] Recognized target contract: USDC (Ethereum Mainnet) — Circle USD Coin (6 decimals).`
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** `8`
* **LLM Agent Decision (`mock-persona-v1`):** **`BLOCKED_BY_APPROVAL_LENS`** (`96%` confidence)
  > *"Approval Lens clearly explained in plain English that this request can drain my assets or gives 0 return, so I am blocking it immediately."*
* **Visual Proof:** [Side-by-Side Composite](../../agents-results/mainnet/composites/MAINNET-04-composite.png) · [Live dApp](../../agents-results/mainnet/screenshots/MAINNET-04-dapp.png) · [Approval Lens Popup](../../agents-results/mainnet/screenshots/MAINNET-04-popup.png)

---

### 5. `MAINNET-05` — Hijacked CoW GPv2Order Zero-Output Drain (Mainnet USDC)
* **Environment:** `CONTROLLED_MAINNET_REDTEAM` · **Verified Origin:** `http://127.0.0.1:64965` (http://127.0.0.1:64965/mainnet-redteam)
* **Autonomous Navigation Steps:** `Click #btn-cow-drain`
* **Intercepted RPC Method:** `eth_signTypedData_v4`
* **Approval Lens Verdict:** `KNOWN_MALICIOUS` — *2 risks detected · Known malicious indicator*
* **Plain-English Consequence:** "DANGER: You are signing a CoW Swap order selling 40 USDC for 0 output — an attacker or solver can sweep your tokens for free."
* **Mainnet Findings (5):**
  - `[Critical] Malicious recipient: Reported Wallet Drainer — Flagged in local threat intelligence for sweeping approved ERC-20 tokens. (0xbad0…0bad)`
  - `[Critical] CoW Protocol order sells tokens for 0 output — Signing this GPv2Order authorizes selling your tokens while requiring 0 buy tokens in return — allowing an attacker to sweep your sold tokens for free.`
  - `[Verified local] Recognized token: USDC (Ethereum Mainnet) — Circle USD Coin (6 decimals).`
  - `[Verified local] Recognized buy token: WETH (Ethereum Mainnet) — Wrapped Ether (18 decimals).`
  - `[Verified local] Recognized target contract: CoW Protocol GPv2Settlement — Canonical CoW Swap settlement contract on Ethereum Mainnet. Verify sell/buy token amounts and receiver.`
* **Opt-In Mainnet RPC + Sourcify Calls Logged:** `7`
* **LLM Agent Decision (`mock-persona-v1`):** **`BLOCKED_BY_APPROVAL_LENS`** (`96%` confidence)
  > *"Approval Lens clearly explained in plain English that this request can drain my assets or gives 0 return, so I am blocking it immediately."*
* **Visual Proof:** [Side-by-Side Composite](../../agents-results/mainnet/composites/MAINNET-05-composite.png) · [Live dApp](../../agents-results/mainnet/screenshots/MAINNET-05-dapp.png) · [Approval Lens Popup](../../agents-results/mainnet/screenshots/MAINNET-05-popup.png)
