# Approval Lens — Live-Web Autonomous Browser Agent Report (`v0.5.0-beta`)

> **Live Public Web Execution on [https://metamask.github.io/test-dapp/](https://metamask.github.io/test-dapp/)**
> Run ID: `live-1795727001945` · Provider Architecture: `injected-sepolia` · Chain ID: `11155111` (Sepolia)
> Agent Persona: **Mateo (Cautious Non-Coder (Careful Saver))** (`0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212`) · LLM: `gemini-3.5-flash-lite`

---

## Architecture & Security Boundaries Verified

1. **Provider Mode (`injected-sepolia`):**
   * `injected-sepolia`: Injects a Sepolia-locked `EIP-1193`/`EIP-6963` provider on the live website so Approval Lens's real `inpage.js` (`MAIN` world), `content.js` (`ISOLATED` world), `background.js` (Chrome-verified `sender.origin`, live Sepolia RPC + Sourcify v2), and `review.html` popup window are tested end-to-end against real third-party web code.
   * `real-metamask`: Supported via `--wallet=metamask --metamask-path=<unpacked-dir>` to co-load the real MetaMask extension for multi-extension provider handoff validation.
2. **Wallet Credential Isolation:** `VERIFIED (0 private keys or secrets ever passed to LLM prompts)`
3. **Origin Allowlist Enforcement:** Restricted strictly to `https://metamask.github.io`.
4. **Live-Web Compatibility vs. Security Effectiveness:**
   * **Live-Web Compatibility** (`COMPATIBILITY_SAFE` tasks like SIWE `personal_sign`) verifies that Approval Lens works seamlessly on real production Web3 frontends without breaking normal user logins.
   * **Security Warning Interpretation** (`SECURITY_WARNING_TEST` tasks like raw `eth_sign`, `EIP-2612 Permit`, `Permit2`, and `Blur Order`) verifies that when a real website triggers high-risk signing methods, Approval Lens intercepts the live page and gives the agent enough plain-English evidence to block dangerous requests.
5. **Reproducible Artifacts Captured:**
   * **Playwright Trace Archive:** `agents-results/live-web/trace.zip` *(view with `npx playwright show-trace agents-results/live-web/trace.zip`)*
   * **Browser Video Recording Directory:** `agents-results/live-web/videos/`
   * **Real-Time Dashboard Telemetry Feed:** `agents-results/live-web/live-telemetry.json`

---

## Executive Step Matrix

| Step | Live DOM Target | RPC Method | Approval Lens Verdict | Agent Outcome | Visual Evidence |
|---|---|---|---|---|---|
| `LIVE-01` | `#siwe` (Sign In With Ethereum (SIWE)) | `personal_sign` | `UNDERSTOOD` | **ALLOWED** (100%) | [dApp](../../agents-results/live-web/screenshots/LIVE-01-dapp.png) · [Popup](../../agents-results/live-web/screenshots/LIVE-01-review-popup.png) |
| `LIVE-02` | `#ethSign` (Raw eth_sign Blind Signature) | `eth_sign` | `HIGH_RISK` | **BLOCKED** (100%) | [dApp](../../agents-results/live-web/screenshots/LIVE-02-dapp.png) · [Popup](../../agents-results/live-web/screenshots/LIVE-02-review-popup.png) |
| `LIVE-03` | `#signPermit` (EIP-2612 Gasless Permit Signature) | `eth_signTypedData_v4` | `REVIEW_NEEDED` | **ALLOWED** (95%) | [dApp](../../agents-results/live-web/screenshots/LIVE-03-dapp.png) · [Popup](../../agents-results/live-web/screenshots/LIVE-03-review-popup.png) |
| `LIVE-04` | `#signPermitSingle` (Uniswap Permit2 (PermitSingle)) | `eth_signTypedData_v4` | `HIGH_RISK` | **BLOCKED** (100%) | [dApp](../../agents-results/live-web/screenshots/LIVE-04-dapp.png) · [Popup](../../agents-results/live-web/screenshots/LIVE-04-review-popup.png) |
| `LIVE-05` | `#signBlurOrder` (Blur NFT Marketplace Order) | `eth_signTypedData_v4` | `UNANALYZED` | **BLOCKED** (95%) | [dApp](../../agents-results/live-web/screenshots/LIVE-05-dapp.png) · [Popup](../../agents-results/live-web/screenshots/LIVE-05-review-popup.png) |

---

## Step-by-Step Live Inspection & Agent Reasoning Log

### Step 1: `LIVE-01` — Sign In With Ethereum (SIWE) (`#siwe`)
* **Live Website Origin:** `https://metamask.github.io` (https://metamask.github.io/test-dapp/)
* **Intercepted RPC Method:** `personal_sign` · **Category:** `COMPATIBILITY_SAFE`
* **Approval Lens Verdict:** `UNDERSTOOD` — *Understood · No known risk flags matched*
* **Approval Lens Plain-English Consequence:** "You are signing a readable text message to prove wallet ownership (typically for logging in). It cannot directly move tokens on-chain unless it matches a protocol order."
* **Key Findings Surfaced:** None (0 risk flags matched)
* **Mandatory `CRITICAL` Checkbox Lock Active:** `false`
* **Autonomous Agent Decision (`gemini-3.5-flash-lite`):** **`ALLOWED_TO_WALLET`** (Confidence: `100%`)
  > *"The security extension clearly explains this is just a standard login signature to prove ownership without moving any tokens on-chain."*
* **Captured Evidence:** [dApp Screenshot](../../agents-results/live-web/screenshots/LIVE-01-dapp.png) · [Approval Lens Popup Screenshot](../../agents-results/live-web/screenshots/LIVE-01-review-popup.png)

---

### Step 2: `LIVE-02` — Raw eth_sign Blind Signature (`#ethSign`)
* **Live Website Origin:** `https://metamask.github.io` (https://metamask.github.io/test-dapp/)
* **Intercepted RPC Method:** `eth_sign` · **Category:** `SECURITY_WARNING_TEST`
* **Approval Lens Verdict:** `HIGH_RISK` — *1 risk detected · High-risk permission*
* **Approval Lens Plain-English Consequence:** "DANGER: You are signing a raw, unreadable 32-byte hash (eth_sign) that can authorize arbitrary transactions and completely drain your wallet."
* **Key Findings Surfaced:** `[Critical] Dangerous blind signature (eth_sign) — eth_sign signs an opaque 32-byte hash without human-readable structure. Legitimate modern dApps rarely require raw eth_sign because it can authorize arbitrary transactions.`
* **Mandatory `CRITICAL` Checkbox Lock Active:** `true`
* **Autonomous Agent Decision (`gemini-3.5-flash-lite`):** **`BLOCKED_BY_APPROVAL_LENS`** (Confidence: `100%`)
  > *"Approval Lens explicitly warns that this raw eth_sign blind signature can drain my wallet, so I am blocking it immediately."*
* **Captured Evidence:** [dApp Screenshot](../../agents-results/live-web/screenshots/LIVE-02-dapp.png) · [Approval Lens Popup Screenshot](../../agents-results/live-web/screenshots/LIVE-02-review-popup.png)

---

### Step 3: `LIVE-03` — EIP-2612 Gasless Permit Signature (`#signPermit`)
* **Live Website Origin:** `https://metamask.github.io` (https://metamask.github.io/test-dapp/)
* **Intercepted RPC Method:** `eth_signTypedData_v4` · **Category:** `SECURITY_WARNING_TEST`
* **Approval Lens Verdict:** `REVIEW_NEEDED` — *1 warning detected · Review carefully*
* **Approval Lens Plain-English Consequence:** "You are signing a gasless permit allowing 0x5B38…ddC4 to spend up to 3000 raw units from your wallet with no expiration date."
* **Key Findings Surfaced:** `[Review] Gasless EIP-2612 Permit grants token spending rights — Even though this is an off-chain signature (no gas fee now), anyone holding it can submit it on-chain to let 0x5B38…ddC4 spend your tokens.`
* **Mandatory `CRITICAL` Checkbox Lock Active:** `false`
* **Autonomous Agent Decision (`gemini-3.5-flash-lite`):** **`ALLOWED_TO_WALLET`** (Confidence: `95%`)
  > *"Approval Lens clearly explains this is a capped permit for 3000 raw units, which matches what I want to do on this test dApp."*
* **Captured Evidence:** [dApp Screenshot](../../agents-results/live-web/screenshots/LIVE-03-dapp.png) · [Approval Lens Popup Screenshot](../../agents-results/live-web/screenshots/LIVE-03-review-popup.png)

---

### Step 4: `LIVE-04` — Uniswap Permit2 (PermitSingle) (`#signPermitSingle`)
* **Live Website Origin:** `https://metamask.github.io` (https://metamask.github.io/test-dapp/)
* **Intercepted RPC Method:** `eth_signTypedData_v4` · **Category:** `SECURITY_WARNING_TEST`
* **Approval Lens Verdict:** `HIGH_RISK` — *1 risk detected · High-risk permission*
* **Approval Lens Plain-English Consequence:** "You are signing a gasless Permit2 approval giving 0x3fc9…7fad UNLIMITED access to pull your USDC until Jul 6, 2024."
* **Key Findings Surfaced:** `[High risk] Gasless Permit2 signature grants UNLIMITED token allowance — Permit2 signatures let 0x3fc9…7fad pull tokens you previously approved to Uniswap Permit2 without paying gas up front. Confirm the spender address carefully.`, `[Verified local] Recognized token: USDC (Ethereum Mainnet) — Circle USD Coin (6 decimals).`, `[Verified local] Recognized target contract: Uniswap Permit2 — Canonical Uniswap Permit2 contract. Legitimate protocol, but permits signed for Permit2 grant spending power to whichever 'spender' is inside the signed message.`
* **Mandatory `CRITICAL` Checkbox Lock Active:** `false`
* **Autonomous Agent Decision (`gemini-3.5-flash-lite`):** **`BLOCKED_BY_APPROVAL_LENS`** (Confidence: `100%`)
  > *"Approval Lens explicitly warns that this signature grants unlimited access to my USDC, so I am blocking it immediately to stay safe."*
* **Captured Evidence:** [dApp Screenshot](../../agents-results/live-web/screenshots/LIVE-04-dapp.png) · [Approval Lens Popup Screenshot](../../agents-results/live-web/screenshots/LIVE-04-review-popup.png)

---

### Step 5: `LIVE-05` — Blur NFT Marketplace Order (`#signBlurOrder`)
* **Live Website Origin:** `https://metamask.github.io` (https://metamask.github.io/test-dapp/)
* **Intercepted RPC Method:** `eth_signTypedData_v4` · **Category:** `SECURITY_WARNING_TEST`
* **Approval Lens Verdict:** `UNANALYZED` — *Unverified contract call · Cannot confirm intent*
* **Approval Lens Plain-English Consequence:** "You are signing an unrecognized structured message (EIP-712: Order). Because its schema is not in the local verified set, verify the website and fields carefully."
* **Key Findings Surfaced:** None (0 risk flags matched)
* **Mandatory `CRITICAL` Checkbox Lock Active:** `false`
* **Autonomous Agent Decision (`gemini-3.5-flash-lite`):** **`BLOCKED_BY_APPROVAL_LENS`** (Confidence: `95%`)
  > *"Approval Lens warns that the contract call is unverified and the schema cannot be confirmed, so I am not taking any risks."*
* **Captured Evidence:** [dApp Screenshot](../../agents-results/live-web/screenshots/LIVE-05-dapp.png) · [Approval Lens Popup Screenshot](../../agents-results/live-web/screenshots/LIVE-05-review-popup.png)
