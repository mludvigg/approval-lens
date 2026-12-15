# Approval Lens — Real MetaMask (`v13.60.0.0`) Packaged RC Acceptance Report

> **Run ID:** `real-mm-rc-1797345185605` · **Executed At:** `2026-12-15T14:33:05.605Z`
> **Packaged Release Candidate:** `approval-lens-v0.5.0-rc.1.zip` (`218025` bytes · SHA-256: `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09` · Source Commit: `a249a4ca3e15b6decc630e34dae005b2b312e6ff`)
> **Co-Loaded Extensions:** `Approval Lens — Sepolia Closed Beta` `v0.5.0-rc.1` (`chrome-extension://dgpoakanmagegeboaiegbiglddbhomgi`) + Official MetaMask `v13.60.0.0` (`chrome-extension://jloillmjhkbnagajdpemnblfbfoghflc`)
> **Extension Load Order Tested:** `MetaMask FIRST, Approval Lens Packaged RC SECOND` *(strictest `document_start` contention path)*
> **Wallet Isolation:** Disposable Sepolia-only test wallet (`0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`) · `0` personal wallets · `0` LLM prompts · Artifact secret scan: **`CLEAN (14 files + trace.zip verified)`**

---

## 1. Self-Reported Test Claims vs. Independently Verified Evidence

Per strict engineering validation standards, the table below separates what the runner's DOM/JS assertions observed from **independent external evidence** (packaged ZIP SHA-256 verification, direct MetaMask `ApprovalController` `notification.html` probes, Chromium target lifecycle events, binary `trace.zip` archive inspection, and live JSON-RPC queries against `https://ethereum-sepolia-rpc.publicnode.com`):

| Validation Dimension | Automated Test Observation (DOM / EIP-1193 Return) | Independent External Verification (Trace / MetaMask `notification.html` Probe / On-Chain Sepolia RPC) |
|---|---|---|
| **1. Packaged RC Co-Loading & First-Run Onboarding** | Unzipped `approval-lens-v0.5.0-rc.1.zip` co-loaded alongside MetaMask in a fresh Chrome profile; Warm Oat Light (`data-theme="light"`) onboarding gated `Continue` until disposable-Sepolia checkbox was checked, then displayed `Sepolia protection enabled`; `Settings ›` toggled RPC/Sourcify & Nocturne Dark cleanly. | Archive SHA-256 verified against `release/SHA256SUMS.txt` before unpack; Chromium registered both MV3 service workers (`dgpoakanmagegeboaiegbiglddbhomgi` & `jloillmjhkbnagajdpemnblfbfoghflc`) with `0` page errors. Screenshots: [00-rc-onboarding-popup.png](../../agents-results/real-metamask/screenshots/00-rc-onboarding-popup.png) · [00b-rc-control-center.png](../../agents-results/real-metamask/screenshots/00b-rc-control-center.png). |
| **2. Provider Communication & Sepolia Switch** | Test Lab discovered `MetaMask (EIP-6963)`; `eth_requestAccounts` returned `0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`; `eth_chainId` switched to `0xaa36a7` (`11155111`) without triggering Approval Lens. | MetaMask `notification.html` rendered Connect approval directly (`0` Approval Lens popups on non-signing RPCs). Screenshot: [01-connected-sepolia.png](../../agents-results/real-metamask/screenshots/01-connected-sepolia.png). |
| **3. Harmless Tx (`0.00001 SepoliaETH`) -> `ALLOW` -> Real MetaMask Broadcast** | Approval Lens intercepted as `UNDERSTOOD` (`0.00001 ETH`) in Optical Precision UI; clicking *Proceed to wallet* forwarded to MetaMask; clicking *Confirm* returned tx hash `0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd`. | **1. Pre-Allow MetaMask Probe:** While Approval Lens held the tx, `notification.html` had `hasPendingApproval = false` (`rendered_idle_wallet_home`).<br>**2. Independent Sepolia RPC `eth_getTransactionReceipt`:**<br>• Block: **`#12343399`** · Status: **`success`** · Gas Used: `21000`<br>• From: `0x12df61b7d14e0181a1bd0e372cde0c1ec22d5212` → To: `0x061b35bec0e6db69cfcdc08453963b1ed357c3ad`<br>• On-chain sender nonce advanced **`10 → 11`**<br>• [Live Sepolia Etherscan Receipt](https://sepolia.etherscan.io/tx/0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd)<br>• Screenshots: [Approval Lens](../../agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png) · [Real MetaMask Confirm](../../agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png) |
| **4. High-Risk Drainer (`SepoliaUSDC.approve(0xbad0…0bad, MAX_UINT256)`) -> `BLOCK`** | Approval Lens intercepted as `KNOWN_MALICIOUS` (scoped to Sepolia `USDC`) with `Proceed to wallet` disabled behind `CRITICAL` checkbox; clicking *Block request (Recommended)* rejected dApp call with EIP-1193 code `4001`. | **3 Independent Proofs Wallet Was Never Reached:**<br>1. **MetaMask `ApprovalController` Probe:** Direct inspection of `notification.html` post-block confirmed **`hasPendingApproval = false`** (`rendered_idle_wallet_home`, `0` popup windows spawned).<br>2. **On-Chain Nonce:** Queried live on Sepolia → remained **`11`** (`0` new transactions signed/broadcast).<br>3. **On-Chain `SepoliaUSDC.allowance`:** Queried live at `0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238` → remained **`0`**.<br>• Screenshots: [Approval Lens Locked](../../agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png) · [dApp 4001 Rejected](../../agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png) · [MetaMask Idle After Block](../../agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png) |
| **5. Restricted-Network Policy Enforcement (Mainnet `0x1` & Cross-Chain `EIP-712`)** | Cross-chain Mainnet `Permit` (`domain.chainId = 1` on Sepolia) AND active Ethereum Mainnet (`0x1`) `eth_sendTransaction` both triggered `CLOSED_BETA_SEPOLIA_ONLY_POLICY` alert with `Proceed to wallet` button omitted (`count = 0`) and rejected with `4001`. | Direct MetaMask `notification.html` probe after both policy blocks confirmed **`hasPendingApproval = false`** (`0` MetaMask popups spawned). Screenshot: [07-rc-restricted-network-blocked.png](../../agents-results/real-metamask/screenshots/07-rc-restricted-network-blocked.png). |
| **6. Reproducible Trace & Credential Hygiene** | Ephemeral MetaMask onboarding & disposable key import completed *before* `context.tracing.start()`. | `trace.zip` (`9414 KB`, SHA-256 `6c67b5a0f72b83ff…`) independently parsed: `40` Approval Lens review trace refs, `18` MetaMask notification trace refs, **`0` secret bytes leaked**. |

---

## 2. Preserved Artifacts & How to Inspect

* **Playwright Trace Archive:** `agents-results/real-metamask/trace.zip`
  ```bash
  npx playwright show-trace agents-results/real-metamask/trace.zip
  ```
* **Structured JSON Evidence Ledger:** [validation-evidence.json](../../agents-results/real-metamask/validation-evidence.json)
* **Live Sepolia Etherscan Transaction:** [0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd](https://sepolia.etherscan.io/tx/0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd)
* **Step-by-Step Screenshots:**
  1. [00-rc-onboarding-popup.png](../../agents-results/real-metamask/screenshots/00-rc-onboarding-popup.png) — First-run disposable Sepolia test-wallet onboarding in Warm Oat Daytime
  2. [00b-rc-control-center.png](../../agents-results/real-metamask/screenshots/00b-rc-control-center.png) — Optical Precision Control Center (`Sepolia protection enabled`) after onboarding & `Settings ›` configuration
  3. [01-connected-sepolia.png](../../agents-results/real-metamask/screenshots/01-connected-sepolia.png) — Real MetaMask connected via EIP-6963 on Sepolia (`0xaa36a7`)
  4. [02-harmless-tx-approval-lens.png](../../agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png) — Approval Lens intercepting harmless `0.00001 ETH` transfer *before* MetaMask receives it
  5. [03-harmless-tx-metamask-confirm.png](../../agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png) — Real MetaMask `notification.html` confirmation UI after clicking *Proceed to wallet*
  6. [04-harmless-tx-confirmed-dapp.png](../../agents-results/real-metamask/screenshots/04-harmless-tx-confirmed-dapp.png) — dApp receiving confirmed Sepolia transaction hash from MetaMask
  7. [05-high-risk-approval-lens-locked.png](../../agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png) — Approval Lens locking malicious unlimited `Sepolia USDC` approval (`Proceed to wallet` disabled)
  8. [06-high-risk-blocked-dapp.png](../../agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png) — dApp rejected (`4001`) with `0` MetaMask approvals queued
  9. [06b-metamask-idle-after-block.png](../../agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png) — Direct MetaMask `notification.html` probe post-block showing idle wallet state (`0` pending approvals)
  10. [07-rc-restricted-network-blocked.png](../../agents-results/real-metamask/screenshots/07-rc-restricted-network-blocked.png) — Non-Sepolia request hard-blocked by Closed Beta policy (`Proceed to wallet` omitted)
