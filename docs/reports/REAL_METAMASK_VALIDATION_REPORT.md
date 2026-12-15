# Approval Lens — Real MetaMask (`v13.60.0.0`) Integration & Sepolia Validation Report

> **Run ID:** `real-mm-1796769132738` · **Executed At:** `2026-12-08T22:32:12.738Z`
> **Co-Loaded Extensions:** Approval Lens `v0.5.0-beta` (`chrome-extension://foajfolkkeabadpplgoaiibcbabbjabo`) + Official MetaMask `v13.60.0.0` (`chrome-extension://jloillmjhkbnagajdpemnblfbfoghflc`)
> **Extension Load Order Tested:** `MetaMask FIRST, Approval Lens SECOND` *(strictest `document_start` contention path)*
> **Wallet Isolation:** Disposable Sepolia-only test wallet (`0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`) · `0` personal wallets · `0` LLM prompts · Artifact secret scan: **`CLEAN (11 files + trace.zip verified)`**

---

## 1. Self-Reported Test Claims vs. Independently Verified Evidence

Per strict engineering validation standards, the table below separates what the runner's DOM/JS assertions observed from **independent external evidence** (direct MetaMask `ApprovalController` `notification.html` probes, Chromium target lifecycle events, binary `trace.zip` archive inspection, and live JSON-RPC queries against `https://ethereum-sepolia-rpc.publicnode.com`):

| Validation Dimension | Automated Test Observation (DOM / EIP-1193 Return) | Independent External Verification (Trace / MetaMask `notification.html` Probe / On-Chain Sepolia RPC) |
|---|---|---|
| **1. Co-Loading & LavaMoat Compatibility** | Both extensions initialized in isolated Chrome profile; Test Lab discovered `MetaMask (EIP-6963)`. | Chromium registered both MV3 service workers (`foajfolkkeabadpplgoaiibcbabbjabo` & `jloillmjhkbnagajdpemnblfbfoghflc`) simultaneously with `0` page errors. Official MetaMask release zip SHA-256: `d05f308e6181f7d3…`. |
| **2. Provider Communication & Sepolia Switch** | `eth_requestAccounts` returned `0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`; `eth_chainId` switched to `0xaa36a7` (`11155111`) without triggering Approval Lens. | MetaMask `notification.html` rendered Connect approval directly (`0` Approval Lens popups on non-signing RPCs). Screenshot: [01-connected-sepolia.png](../../agents-results/real-metamask/screenshots/01-connected-sepolia.png). |
| **3. Harmless Tx (`0.00001 SepoliaETH`) -> `ALLOW` -> Real MetaMask Broadcast** | Approval Lens intercepted as `UNDERSTOOD` (`0.00001 ETH`); clicking *Proceed to wallet* forwarded to MetaMask; clicking *Confirm* returned tx hash `0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9`. | **1. Pre-Allow MetaMask Probe:** While Approval Lens held the tx, `notification.html` had `hasPendingApproval = false` (`rendered_idle_wallet_home`).<br>**2. Independent Sepolia RPC `eth_getTransactionReceipt`:**<br>• Block: **`#12298245`** · Status: **`success`** · Gas Used: `21000`<br>• From: `0x12df61b7d14e0181a1bd0e372cde0c1ec22d5212` → To: `0x061b35bec0e6db69cfcdc08453963b1ed357c3ad`<br>• On-chain sender nonce advanced **`8 → 9`**<br>• [Live Sepolia Etherscan Receipt](https://sepolia.etherscan.io/tx/0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9)<br>• Screenshots: [Approval Lens](../../agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png) · [Real MetaMask Confirm](../../agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png) |
| **4. High-Risk Drainer (`SepoliaUSDC.approve(0xbad0…0bad, MAX_UINT256)`) -> `BLOCK`** | Approval Lens intercepted as `KNOWN_MALICIOUS` (scoped to Sepolia `USDC`) with `Proceed` button disabled behind `CRITICAL` checkbox; clicking *Block* rejected dApp call with EIP-1193 code `4001`. | **3 Independent Proofs Wallet Was Never Reached:**<br>1. **MetaMask `ApprovalController` Probe:** Direct inspection of `notification.html` post-block confirmed **`hasPendingApproval = false`** (`rendered_idle_wallet_home`, `0` popup windows spawned).<br>2. **On-Chain Nonce:** Queried live on Sepolia → remained **`9`** (`0` new transactions signed/broadcast).<br>3. **On-Chain `SepoliaUSDC.allowance`:** Queried live at `0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238` → remained **`0`**.<br>• Screenshots: [Approval Lens Locked](../../agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png) · [dApp 4001 Rejected](../../agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png) · [MetaMask Idle After Block](../../agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png) |
| **5. Reproducible Trace & Credential Hygiene** | Ephemeral onboarding & disposable key import completed *before* `context.tracing.start()`. | `trace.zip` (`8994 KB`, SHA-256 `abf7b7378752528f…`) independently parsed: `16` Approval Lens review trace refs, `15` MetaMask notification trace refs, **`0` secret bytes leaked**. |

---

## 2. Preserved Artifacts & How to Inspect

* **Playwright Trace Archive:** `agents-results/real-metamask/trace.zip`
  ```bash
  npx playwright show-trace agents-results/real-metamask/trace.zip
  ```
* **Structured JSON Evidence Ledger:** [validation-evidence.json](../../agents-results/real-metamask/validation-evidence.json)
* **Live Sepolia Etherscan Transaction:** [0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9](https://sepolia.etherscan.io/tx/0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9)
* **Step-by-Step Screenshots:**
  1. [01-connected-sepolia.png](../../agents-results/real-metamask/screenshots/01-connected-sepolia.png) — Real MetaMask connected via EIP-6963 on Sepolia (`0xaa36a7`)
  2. [02-harmless-tx-approval-lens.png](../../agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png) — Approval Lens intercepting harmless `0.00001 ETH` transfer *before* MetaMask receives it
  3. [03-harmless-tx-metamask-confirm.png](../../agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png) — Real MetaMask `notification.html` confirmation UI after clicking *Proceed to wallet*
  4. [04-harmless-tx-confirmed-dapp.png](../../agents-results/real-metamask/screenshots/04-harmless-tx-confirmed-dapp.png) — dApp receiving confirmed Sepolia transaction hash from MetaMask
  5. [05-high-risk-approval-lens-locked.png](../../agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png) — Approval Lens locking malicious unlimited `Sepolia USDC` approval (`Proceed` disabled)
  6. [06-high-risk-blocked-dapp.png](../../agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png) — dApp rejected (`4001`) with `0` MetaMask approvals queued
  7. [06b-metamask-idle-after-block.png](../../agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png) — Direct MetaMask `notification.html` probe post-block showing idle wallet state (`0` pending approvals)
