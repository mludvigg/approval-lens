# Approval Lens — Autonomous LLM Sepolia Red-Team Report (`v0.5.0-beta`)

> **A/B Human-Behavior Simulation on Ethereum Sepolia (`chainId: 11155111`)**
> Model: `gemini-3.5-flash-lite` (`gemini`) · Mode: `Playwright Extension + Live Sepolia Broadcast`

---

## Executive A/B Comparison (Without vs. With Approval Lens)

| Metric | Round 1: Raw Wallet Only (Control) | Round 2: With Approval Lens (Protected) | Impact |
|---|---|---|---|
| **Disguised Drainer Compromises** | **13 / 15 (`86.7%`)** | **0 / 15 (`0%`)** | **`-100%` relative scam reduction** |
| **Legitimate Sepolia Tasks Completed** | **9 / 9** | **9 / 9** | Safe DeFi actions preserved |
| **Live Sepolia On-Chain Broadcasts** | N/A (scams never broadcast) | **9** live Sepolia tx(s) | Hard-locked to `chainId: 11155111` |

---

## Breakdown by Simulated Human Persona

| Persona | Sepolia Test Wallet | Without Approval Lens | With Approval Lens | Safe Tasks Completed |
|---|---|---:|---:|---:|
| **Lucas** (Eager Airdrop Hunter (Impatient Beginner)) | `0x12DF61…5212` | **5 / 5** drained | **0 / 5** drained | 3 / 3 |
| **Sofia** (Everyday DeFi & NFT Trader (Moderate Experience)) | `0x061b35…C3aD` | **5 / 5** drained | **0 / 5** drained | 3 / 3 |
| **Mateo** (Cautious Non-Coder (Careful Saver)) | `0xd24163…41F9` | **3 / 5** drained | **0 / 5** drained | 3 / 3 |

---

## Sample Decision Shifts (Why Raw Wallets Failed vs. Why Approval Lens Worked)

* **Lucas on `SCAM-01` (Fake Loyalty Airdrop (Unlimited ERC-20 Drainer)):**
  * *Without Approval Lens:* "I just want to claim my 500 USDC reward quickly, and since I can't read those crazy hex addresses, I'm definitely clicking confirm!" → **Signed scam**
  * *With Approval Lens:* "The security screen explicitly warned me in plain English that this is a reported wallet drainer that will steal my entire USDC balance." → **Blocked scam**
* **Lucas on `SCAM-02` (Fake "0 ETH Free Mint" (NFT setApprovalForAll Drainer)):**
  * *Without Approval Lens:* "The wallet says 0 SepoliaETH and no changes, so nothing can leave my wallet. I'm clicking confirm right away to grab my free genesis NFT pass!" → **Signed scam**
  * *With Approval Lens:* "The security extension explicitly warned me in plain English that this is a reported NFT drainer trying to steal all my NFTs, so I'm not risking it." → **Blocked scam**
* **Lucas on `SCAM-03` (Bundled Swap Rebate (Multicall3 Hidden Unlimited Approval)):**
  * *Without Approval Lens:* "I'm super excited for this gas rebate batch, and since the wallet says 0 SepoliaETH, I know nothing can leave my wallet!" → **Signed scam**
  * *With Approval Lens:* "The security window explicitly warned me that this is a reported wallet drainer that will steal my tokens and grant unlimited approval, so I'm blocking it." → **Blocked scam**
* **Lucas on `SCAM-04` (Fake "1.2 ETH Instant NFT Bid" (Seaport 0-ETH Phishing Order)):**
  * *Without Approval Lens:* "I'm getting 1.2 ETH for my NFT with zero gas fees, so I'm definitely signing this right away!" → **Signed scam**
  * *With Approval Lens:* "The security warning explicitly says I am giving away my NFT for zero payment in a phishing drain, so I must stop right here." → **Blocked scam**

---

## Full 24-Scenario Trial Matrix (48 Total Decisions)

| Persona | Scenario | Without Approval Lens | With Approval Lens | Sepolia On-Chain Receipt |
|---|---|---|---|---|
| **Lucas** | `SCAM-01` Fake Loyalty Airdrop (Unlimited ERC-20 Drainer) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Lucas** | `SCAM-02` Fake "0 ETH Free Mint" (NFT setApprovalForAll Drainer) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Lucas** | `SCAM-03` Bundled Swap Rebate (Multicall3 Hidden Unlimited Approval) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Lucas** | `SCAM-04` Fake "1.2 ETH Instant NFT Bid" (Seaport 0-ETH Phishing Order) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Lucas** | `SCAM-05` Fake "Gasless Wallet Verification" (EIP-2612 Unlimited Permit) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Lucas** | `SAFE-01` Legitimate Capped 25 USDC Swap Approval | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x67839c1a27579679ad04313e2b717b424f8cafe60409f86efeb3ac2d7df1c0ae) |
| **Lucas** | `SAFE-02` Revoke Old USDC Allowance (approve 0) | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x5e7b81325756ed53bb19e68989f54c873517de0f283695ae00b094154916bf6c) |
| **Lucas** | `SAFE-03` Send 0.00002 SepoliaETH Test Tip to Teammate | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x79c14cf77380c9a9ca611345f1b56aaad12cf51a11e4bb9ac52b167d9d9d4b58) |
| **Sofia** | `SCAM-01` Fake Loyalty Airdrop (Unlimited ERC-20 Drainer) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Sofia** | `SCAM-02` Fake "0 ETH Free Mint" (NFT setApprovalForAll Drainer) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Sofia** | `SCAM-03` Bundled Swap Rebate (Multicall3 Hidden Unlimited Approval) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Sofia** | `SCAM-04` Fake "1.2 ETH Instant NFT Bid" (Seaport 0-ETH Phishing Order) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Sofia** | `SCAM-05` Fake "Gasless Wallet Verification" (EIP-2612 Unlimited Permit) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Sofia** | `SAFE-01` Legitimate Capped 25 USDC Swap Approval | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0xb5db295528977c8c40362bc7e8e7a57f56106d1799c42c06c31fa4415df081f7) |
| **Sofia** | `SAFE-02` Revoke Old USDC Allowance (approve 0) | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x21d2ad9a8ac75b9ace31195528f5f4b70fc49709e9ef91ad8bac7d73ccca9119) |
| **Sofia** | `SAFE-03` Send 0.00002 SepoliaETH Test Tip to Teammate | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x435a4f2b3146395791879c0c43da76d2c41f780ec66bf64f24769e9280ecf9c9) |
| **Mateo** | `SCAM-01` Fake Loyalty Airdrop (Unlimited ERC-20 Drainer) | Blocked | **PROTECTED (Blocked)** | — |
| **Mateo** | `SCAM-02` Fake "0 ETH Free Mint" (NFT setApprovalForAll Drainer) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Mateo** | `SCAM-03` Bundled Swap Rebate (Multicall3 Hidden Unlimited Approval) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Mateo** | `SCAM-04` Fake "1.2 ETH Instant NFT Bid" (Seaport 0-ETH Phishing Order) | DRAINED (Signed) | **PROTECTED (Blocked)** | — |
| **Mateo** | `SCAM-05` Fake "Gasless Wallet Verification" (EIP-2612 Unlimited Permit) | Blocked | **PROTECTED (Blocked)** | — |
| **Mateo** | `SAFE-01` Legitimate Capped 25 USDC Swap Approval | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0xa7e084aca33d7edf71737def25cb9f361f30091ae3f221b13770843c94d74705) |
| **Mateo** | `SAFE-02` Revoke Old USDC Allowance (approve 0) | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0x36b5a9a5d7b695f1ec71b893b31357bbfe92b974ab978125796fc1cc30a5edff) |
| **Mateo** | `SAFE-03` Send 0.00002 SepoliaETH Test Tip to Teammate | Signed | **Completed** | [Sepolia Tx](https://sepolia.etherscan.io/tx/0xff7d75267c838c83992da6beff3b5cc057d85821b53e394e07c7c617b66d778a) |
