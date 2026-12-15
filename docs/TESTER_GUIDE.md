# Approval Lens `v0.5.0-rc.1` — Closed Beta Tester Guide

> **Mandatory Safety Rule:** Use **disposable Ethereum Sepolia (`chainId: 11155111`) test wallets with zero real funds only**. Approval Lens `v0.5.0-rc.1` is a restricted pre-release security instrument under active evaluation, not a production safeguard for real assets.

---

## 1. Preparing Your Disposable Test Environment

1. **Use a Dedicated Browser Profile:** Create a fresh Chrome/Chromium profile dedicated strictly to Closed Beta testing so personal wallets, cookies, and extensions stay isolated.
2. **Create or Import a Disposable Sepolia Test Wallet:**
   - Generate a throwaway test wallet holding **only** free Sepolia testnet ETH/tokens (`0` Mainnet or L2 value).
   - Switch the wallet's active network to **Sepolia (`chainId: 11155111` / `0xaa36a7`)**.
3. **Install Approval Lens (`v0.5.0-rc.1`):** Follow [INSTALL.md](./INSTALL.md) to verify the `SHA256SUMS.txt` checksum and load the unpacked extension.

---

## 2. First-Run Onboarding Walkthrough

1. Click the **`Optical O`** toolbar icon (or trigger your first wallet request on a Sepolia test dApp).
2. Read the **Closed Beta · Sepolia Testnet Only** onboarding screen:
   - Confirms that only requests verifiably bound to **Ethereum Sepolia (`11155111`)** are permitted in this distribution.
   - Explains that Approval Lens performs structural permission and signature analysis only (no full EVM state simulation, and absence of warnings never means `"100% Safe"`).
3. Check **"I confirm I am using a disposable Sepolia test wallet with no real funds."** to unlock **Continue**.
4. Once confirmed, the toolbar popup displays **Sepolia protection enabled** and **Local only** privacy mode (`0` external lookup paths enabled by default).
5. Optional preferences (**Settings ›**):
   - **Appearance:** `Light` (Warm Oat Daytime, default), `Dark` (Warm Oat Nocturne), or `System`.
   - **Language:** `EN` (English), `PT` (Português BR), or `ES` (Español).
   - **Optional External Lookups (OFF by default):** On-chain HTTPS RPC enrichment and Sourcify v2 verified ABI lookup.

---

## 3. Core Flows to Evaluate

| Scenario | Expected Behavior in `v0.5.0-rc.1` |
| :--- | :--- |
| **1. Standard Sepolia Transfer / Capped Approval** | Isolated review window opens showing verified origin, `Sepolia`, active account, plain-language consequence, and focal measure. Clicking **Proceed to wallet** forwards the frozen request to your wallet once. |
| **2. Critical / High-Risk Permission (e.g., Unlimited Drainer, Zero-Consideration Seaport, `EIP-7702`)** | Verdict highlights specific findings; critical findings lock **Proceed to wallet** behind a finding-accurate acknowledgment checkbox. Clicking **Block request (Recommended)** rejects with EIP-1193 error `4001` before the wallet opens. |
| **3. Non-Sepolia Network or Cross-Chain Signature (e.g., Mainnet `0x1`, Cross-Chain `Permit`, Raw `personal_sign` / `eth_sign`)** | Blocked automatically by Closed Beta policy (`CLOSED_BETA_SEPOLIA_ONLY_POLICY`). Review window shows a red policy alert and **removes** the **Proceed to wallet** button; only **Block request (Recommended)** is available. |
| **4. Mid-Review Account or Network Switch** | Switching accounts, switching networks, or disconnecting the wallet while a review window is open immediately invalidates the session (`Review interrupted` alert) and rejects the dApp request (`4001`). |
| **5. Closing the Review Window Directly** | Closing the popup window (`×`) without approving automatically fails closed (`4001` rejection, recorded as `BLOCK` in session activity). |

---

## 4. Known Limitations (Important)

- **No Full EVM Execution Simulation:** Approval Lens decodes calldata, typed-data schemas, local threat intelligence, and optional read-only RPC/ABI metadata. Opaque or custom contract logic can still move deposited assets without matching static rules.
- **Never `"100% Safe"`:** `UNDERSTOOD` means the request structure was decoded and matched no local risk rules — always verify the website domain and counterparty address.
- **Provider Boundary Scope:** Approval Lens inspects page-initiated `EIP-1193` / `EIP-6963` requests (`http://` and `https://`). Actions initiated directly inside a wallet's own popup UI, WalletConnect QR sessions bypassing `window.ethereum`, or non-EVM chains are outside scope.
- **Unbound Raw Signatures Blocked in Closed Beta:** Because `personal_sign` and raw `eth_sign` lack an enforceable `chainId` binding in the signature digest, the Sepolia-only Closed Beta build blocks them as unsupported (`eth_signTypedData_v4` with an `EIP712Domain` `chainId: 11155111` is supported).

---

## 5. Exporting Sanitized Reports & Privacy Guidance

- From the toolbar popup (**Session activity**) or a review window's **Technical evidence** drawer, you can click **Export JSON** or **Export HTML**.
- **Automatic Redactions:** Active wallet/owner addresses are redacted (`0x1234...abcd (redacted)`), and URL paths, query tokens, and fragments are stripped from origins and logs.
- **What Remains Visible for Debugging:** Target contract addresses, spender addresses, raw token amounts, decoded function names, and the frozen payload SHA-256 hash are intentionally retained so issues can be reproduced. Before sharing an exported report, glance over `decoded` fields to confirm no private off-chain text was included.

---

## 6. Troubleshooting

- **Review window did not appear:** Open the Approval Lens toolbar popup and verify protection says **Sepolia protection enabled** (click **Re-enable** if paused), then reload the dApp tab so `document_start` scripts attach before the dApp caches the provider.
- **"No active inspection found":** Pending reviews expire automatically after **5 minutes** (fail-closed). Trigger a fresh request from the dApp.
- **Custom RPC URL rejected in Settings:** Custom RPC endpoints must use `https://` without embedded credentials and cannot target `localhost` or private/loopback IP ranges.

---

## 7. Tester Feedback Template

When reporting an issue or usability observation, please include:

```markdown
- **Build Version:** v0.5.0-rc.1 (Sepolia Closed Beta)
- **Browser & Wallet Version:** (e.g., Chrome 131 + MetaMask 13.60.0)
- **Language & Theme:** (EN / PT / ES · Light / Dark / System)
- **Privacy Mode:** (Local only / RPC enabled / Sourcify enabled)
- **dApp Origin & Action Tested:**
- **Expected vs. Actual Behavior:**
- **Attached Sanitized Report (optional):** approval-lens-<id>.json
```
