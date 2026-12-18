# Founder acceptance · Approval Lens #48cd1b57

**Founder only · Pending · Stop before every signature or broadcast.** This checks the review and handoff. No trade, stake, supply, approval, bridge or revocation should take effect.

## Set up once

1. In a separate Chrome profile with MetaMask, open `chrome://extensions` → Developer mode → Load unpacked. Choose `~/Downloads/Approval Lens/release-mainnet/review-48cd1b57`. Disable duplicate builds in this profile. Complete onboarding, then verify Mainnet RC `v0.6.0-rc.1` and **#48cd1b57** in the popup. Leave the frozen Sepolia installation alone.
2. Use an isolated test account with existing balances sufficient for a quote and gas. Never import a primary wallet or add funds or permissions to reach a step. Connect only to the linked origin. Select Ethereum (1) or Arbitrum One (42161) before each request. Stop at any unexpected signature, delegation or wallet setup.
3. In **Settings**, keep **Intercept wallet requests** on. **Local** means both **On-chain RPC enrichment** and **Verified ABI lookup (Sourcify)** off. **RPC only** means the first on, second off. **Both** enables both. Leave custom RPC blank. Opt-in providers may see addresses and request metadata. Reopen the popup to check each change and start a fresh request. Use Local unless specified.

## Decision and evidence for every run

- **B — Block** in Approval Lens. Expect dApp rejection or cancellation (`4001` where exposed), no matching signing/transaction prompt in MetaMask and no state change. A connection dialog is separate.
- **P — Optional repeat** only on the indicated, matching low-concern requests. Choose **Proceed to wallet** once, compare origin, chain, account, amount and action, then **Reject/Cancel in MetaMask immediately**. Expect dApp rejection. History may say Proceed because it records the extension decision. Never sign, confirm in the wallet, send, or override a danger warning. A wallet prompt before a supported review, after B, or with changed details is a stop-and-report failure.
- Record **PASS / FAIL / NOT REACHED** per box, date, Chrome and wallet versions, account type and lookup mode. Capture the dApp quote with domain and chain, review headline, expanded details/findings, lookup log, decision and resulting dApp state. For P include the cancelled wallet step. Save privately outside Git. Crop addresses, balances, account names, tabs and RPC URLs. Never collect keys, recovery words, profiles or raw signed data.
- Compare only matching requests. Record the actual method and stage. If the dApp requires a prior approval or signature, **block that request** and mark later steps **NOT REACHED**. A changed route, missing quote or different permit is a variant. A supported request reaching the wallet without review is a failure. Verdict IDs below are available in JSON even when the headline is localized.

## Suggested run order

### 1 · Lido staking on Ethereum

[stake.lido.fi](https://stake.lido.fi/) · Existing ETH. Connect → Ethereum → Stake → ETH for stETH → enter **0.00013 ETH** → Submit on the site. Repeat with the same input.

- [ ] **Local · B, optional P.** Expect `REVIEW_NEEDED` for a payable, statically inspected call. Capture `eth_sendTransaction`, stETH `0xae7a…fe84`, local `submit(address)`, referral argument, ETH value and zero external lookups by Approval Lens. An unknown high-risk call for this exact deployment and encoding, a remote ABI claim or guaranteed stETH amount fails.
- [ ] **Both · B.** Expect the same verdict and decoded fields. Capture the RPC results, proxy evidence if observed and actual ABI source. Local decoding can skip Sourcify. A 4byte hint is unverified. Flag invented queries, a failed lookup shown as verified, or risk escalation solely from enabling lookup. Record provider failures separately.

### 2 · Aave capped USDC permit on Ethereum

[app.aave.com](https://app.aave.com/) · Existing USDC and insufficient Pool allowance. Select Ethereum Core / V3 → Dashboard → Assets to supply → USDC → Supply → enter **1 USDC** → choose signature/permit approval if offered → request it in the dApp. [Supply flow](https://aave.com/help/supplying/supply-tokens). Stop at the first review.

- [ ] **Local · B.** Expect `REVIEW_NEEDED` for an EIP-2612 spending permit, usually `eth_signTypedData_v4`. Capture USDC, Aave v3 Pool `0x8787…a4e2`, cap 1 USDC (1,000,000 raw), submission deadline in UTC and zero external lookups. The allowance can remain until used, changed or revoked. Unlimited access, automatic allowance expiry at submission deadline or a high alarm solely for this cap fails.
- [ ] **RPC only · B.** Repeat from Supply. Expect `REVIEW_NEEDED` and the same cap. Capture the existing allowance separately (zero, finite, unlimited or unavailable), chain check, RPC status and any **USDC token** proxy finding. Flag a proxy attributed to the Pool without evidence, a failed read reported as zero or a copied requested amount. Query count can vary.

### 3 · Settings, session history and exports

- [ ] **Popup · no dApp required for controls.** From the Chrome toolbar open Approval Lens → Settings. Switch Warm Oat light/dark and EN, PT-BR and ES. Reopen to verify persistence and readable controls. Restore Local. Use the blocked [Aave](https://app.aave.com/) Ethereum permit from step 2 or repeat it with **B**. Settings alone should open no wallet or review. Expect the same `REVIEW_NEEDED`, Pool, cap and deadline across themes.
- [ ] **Back → Session History → matching row → Export JSON and Export HTML.** Open both locally. Compare origin, method, verdict, decision, amount and payload hash. Check JSON for lookup evidence, masked owner and stripped URL paths/queries. Reports retain public contracts, amounts and hashes. Inspect previews before sharing. Capture the settings, row and redacted excerpts. Fail on wrong decision, mismatched reports, exposed account/URL secrets, clipped decision buttons or changed meaning. Exporting should create no wallet request. Avoid clearing unrelated history.

### 4 · Revoke.cash on Ethereum

- [ ] [revoke.cash](https://revoke.cash/) · Use an **existing** nonzero USDC approval to a known spender. Connect → Ethereum → filter USDC → select one ERC-20 allowance → Revoke. **B, optional P.** Expect `UNDERSTOOD` for plain `approve(spender, 0)` without other findings. Capture the original row, token, spender, zero amount and unchanged row after cancellation. Flag a new spending grant, a high alarm solely for removing access or a claim that revocation succeeded. Skip batch and NFT flows.

### 5 · CoW Swap on Ethereum

- [ ] [swap.cow.fi](https://swap.cow.fi/) · Eligible regular account with USDC and insufficient relayer allowance. Swap → sell USDC for ETH → enter a quotable amount → open [gasless approval](https://docs.cow.fi/cow-protocol/tutorials/cow-swap/swap) → request unlimited approval if offered. **B only.** Expect `HIGH_RISK` for unlimited EIP-2612 USDC to GPv2VaultRelayer `0xc92e…0110`. Capture the requested limit, submission deadline, persistent exposure and recognized spender. Future balances may be exposed. Flag a cap equal to the trade, automatic expiry, a malicious label based solely on scope or a claim the order was inspected. Never sign to reach the GPv2 order.

### 6–8 · Uniswap swaps

[app.uniswap.org/swap](https://app.uniswap.org/swap) · Use the existing sell asset plus gas. Connect → choose the network on **both** token selectors → set Sell and Buy as below → enter amount → Swap → Confirm Swap **in the dApp only**, stopping at the first request. [Swap steps](https://support.uniswap.org/hc/en-us/articles/8370549680909-How-to-swap-tokens-with-the-Uniswap-web-app). Use native USDC. Exclude USDC.e.

- [ ] **6 · Ethereum · 0.01 ETH → USDC · B.** Expect `REVIEW_NEEDED` for standalone Universal Router execution with partial static analysis. Capture ETH input, router, wrap and swap commands, recipient and declared minimum where decoded. V4 details can remain unverified. Flag a fabricated approval, guaranteed proceeds, a quote presented as a decoded minimum or a high alarm solely for partial routing.
- [ ] **7 · Ethereum · 1 USDC → ETH · B.** For a three-call `wallet_sendCalls` batch with unlimited grants and partial execution expect `HIGH_RISK`. Capture in order the USDC → Permit2 approval, Permit2 → router allowance and expiry, then router execution and unresolved commands. Flag conflated spenders, a missing grant, invented ERC-20 expiry or neutral notice on that partial batch.
- [ ] **8 · Arbitrum One · 1 USDC → ETH · B.** For Permit2 unlimited allowance plus partial V4 execution expect `HIGH_RISK`. Capture chain 42161, USDC `0xaf88…5831`, router, expiry and actual call count. With only those two calls, flag any new ERC-20 grant, Ethereum-only label or invented destination. A third actual grant must appear separately.

For 7–8, existing approvals and wallet capabilities change the sequence. A recognized, fully decoded broad approval alone may receive `PERMISSION_NOTICE`. A standalone partial execution without stronger findings normally receives `REVIEW_NEEDED`. Record each separately. Do not complete one to obtain another.

### 9 · Bridge initiation from Arbitrum One to Ethereum

- [ ] [Uniswap](https://app.uniswap.org/swap) · Existing Arbitrum USDC and gas. Select Sell USDC on Arbitrum → Buy USDC on Ethereum → use a quotable amount and your own recipient → Review → Approve and swap or the corresponding dApp request. [Bridge steps](https://support.uniswap.org/hc/en-us/articles/31092864580877-How-to-bridge-tokens-using-the-Uniswap-web-app). **B only.** Expect `REVIEW_NEEDED` for a standalone partially verified deposit without stronger findings, or `HIGH_RISK` for unlimited permission plus unresolved routing. Capture the quote beside the decoded source, input, destination, output amount/token and recipient where supported. Across command `0x40` on Arbitrum router v2.1.2 can declare chain 1. Otherwise require uncertainty where evidence is missing. Flag a guessed chain, wrong-chain token, guaranteed delivery or completed bridge claim.

**Feedback** — For each discrepancy include the step, expected and observed behavior, redacted evidence and whether the wallet opened. Keep unreachable stages separate from passes. See [known limitations](KNOWN_LIMITATIONS.md) and [prior controlled results](FOUNDER_FINE_TUNING_REPORT.md).
