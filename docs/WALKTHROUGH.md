# Approval Lens `v0.5.0-beta` — Closed Beta Validation Walkthrough

This walkthrough summarizes our live browser, on-chain Sepolia, and Watch-Only Ethereum Mainnet validation evidence inside the repository.

---

## 1. Real MetaMask `v13.60.0` Co-Loading & On-Chain Sepolia Validation (`npm run agents:metamask`)

* **Full Report (Test Claims vs. Independent Evidence):** [docs/reports/REAL_METAMASK_VALIDATION_REPORT.md](./reports/REAL_METAMASK_VALIDATION_REPORT.md)
* **Structured JSON Evidence Ledger:** [agents-results/real-metamask/validation-evidence.json](../agents-results/real-metamask/validation-evidence.json)
* **Playwright Trace Archive (`0` leaked secrets):** `npx playwright show-trace agents-results/real-metamask/trace.zip`
* **Live Confirmed Sepolia Transaction (Block `#12298245`):** [`0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9`](https://sepolia.etherscan.io/tx/0x38c0aaf64fd28d0027ef131733404a930d43d001d4fd4885d9b7e242dcc0c0c9)

### Step-by-Step Screenshots (`agents-results/real-metamask/screenshots/`)
1. **Connected via EIP-6963 on Sepolia (`0xaa36a7`):** [01-connected-sepolia.png](../agents-results/real-metamask/screenshots/01-connected-sepolia.png)
2. **Harmless `0.00001 ETH` Transfer Intercepted by Approval Lens (`UNDERSTOOD`):** [02-harmless-tx-approval-lens.png](../agents-results/real-metamask/screenshots/02-harmless-tx-approval-lens.png)
3. **Forwarded to Real MetaMask `notification.html` (`0.00001 SepoliaETH`):** [03-harmless-tx-metamask-confirm.png](../agents-results/real-metamask/screenshots/03-harmless-tx-metamask-confirm.png)
4. **Confirmed On-Chain in Sepolia Block `#12296624` (`nonce 6 -> 7`):** [04-harmless-tx-confirmed-dapp.png](../agents-results/real-metamask/screenshots/04-harmless-tx-confirmed-dapp.png)
5. **High-Risk `Sepolia USDC` Unlimited Drainer Locked (`KNOWN_MALICIOUS`):** [05-high-risk-approval-lens-locked.png](../agents-results/real-metamask/screenshots/05-high-risk-approval-lens-locked.png)
6. **Blocked (`4001`) Before Reaching MetaMask (`nonce` unchanged at `7`, `allowance = 0`):** [06-high-risk-blocked-dapp.png](../agents-results/real-metamask/screenshots/06-high-risk-blocked-dapp.png)
7. **Direct MetaMask `notification.html` Probe Post-Block (`0` Pending Approvals):** [06b-metamask-idle-after-block.png](../agents-results/real-metamask/screenshots/06b-metamask-idle-after-block.png)

---

## 2. Watch-Only Ethereum Mainnet (`chainId: 1`) Field Suite (`npm run agents:mainnet`)

* **Full Report:** [docs/reports/MAINNET_AGENT_REPORT.md](./reports/MAINNET_AGENT_REPORT.md)
* **1080p MP4 Side-by-Side Showcase:** [agents-results/mainnet/mainnet-showcase.mp4](../agents-results/mainnet/mainnet-showcase.mp4)
* **Interactive HTML Side-by-Side Replay:** [agents-results/mainnet/replay.html](../agents-results/mainnet/replay.html)
* **Playwright Trace Archive:** `npx playwright show-trace agents-results/mainnet/trace.zip`

---

## 3. Additional Security & Validation Reports

* **Step 1 Pre-Beta Security Hardening Report:** [docs/reports/SECURITY_HARDENING_REPORT.md](./reports/SECURITY_HARDENING_REPORT.md)
* **Live-Web MetaMask Test Dapp Run:** [docs/reports/LIVE_WEB_AGENT_REPORT.md](./reports/LIVE_WEB_AGENT_REPORT.md)
* **Sepolia Persona A/B Red-Team Experiment:** [docs/reports/AGENT_REDTEAM_REPORT.md](./reports/AGENT_REDTEAM_REPORT.md)
* **64-Fixture Offline Benchmark:** [docs/BENCHMARK.md](./BENCHMARK.md)
