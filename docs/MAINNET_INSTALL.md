# Approval Lens `v0.6.0-rc.1` — Mainnet Installation & Testing Guide

> **Pre-Distribution Release Candidate:** Validate in a dedicated Chromium profile before broad user distribution. Review [MAINNET_RELEASE_READINESS.md](./MAINNET_RELEASE_READINESS.md) and [SUPPORTED_NETWORKS_AND_PROTOCOLS.md](./SUPPORTED_NETWORKS_AND_PROTOCOLS.md) for scope and non-simulation limits.

---

## 1. Verify Package Integrity

Before unpacking `approval-lens-v0.6.0-rc.1-mainnet.zip` from `release-mainnet/`:

```bash
cd release-mainnet
shasum -a 256 -c SHA256SUMS.txt
# Expected: approval-lens-v0.6.0-rc.1-mainnet.zip: OK
```

*(Windows PowerShell: `Get-FileHash .\approval-lens-v0.6.0-rc.1-mainnet.zip -Algorithm SHA256` and compare against `SHA256SUMS.txt`.)*

---

## 2. Install Unpacked Release Candidate

```bash
mkdir -p ~/approval-lens-mainnet-rc1
unzip release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip -d ~/approval-lens-mainnet-rc1
```

1. Open Google Chrome / Chromium in a dedicated profile.
2. Visit `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `~/approval-lens-mainnet-rc1`.
3. Confirm the card displays **`Approval Lens — Mainnet RC`**, version **`0.6.0-rc.1`**, and **Permissions: Storage only**.

---

## 3. First-Run Onboarding & Settings

1. Click the **`Optical O`** toolbar icon (or initiate a wallet request).
2. Read the Mainnet scope summary confirming:
   - Static inspection across Ethereum Mainnet, Base, Arbitrum, OP Mainnet, Polygon, and Sepolia.
   - No full EVM execution simulation (never `"100% Safe"`).
   - `0` external RPC or Sourcify queries unless explicitly toggled ON in **Settings ›**.
3. Check the acknowledgment box and click **Continue**.
4. In **Settings ›**, configure optional:
   - **Appearance:** `Light` (Warm Oat Daytime), `Dark` (Warm Oat Nocturne), or `System`.
   - **Language:** `EN`, `PT` (Português BR), or `ES` (Español).
   - **On-chain RPC enrichment / Sourcify v2 ABI lookup** (plus optional validated HTTPS custom RPC endpoint).

---

## 4. Recommended Controlled Manual Checks (No Signing Required)

You can inspect real dApp payloads safely **without confirming in your wallet** (just click **Block request** in Approval Lens or **Reject** inside MetaMask/Rabby):
- **Revoke.cash (`revoke.cash`):** Trigger a token revoke (`approve(spender, 0)`) and verify it explains revocation cleanly (`UNDERSTOOD`).
- **Uniswap (`app.uniswap.org`) / CoW Swap (`swap.cow.fi`) / Aave (`app.aave.com`):** Switch between Ethereum (`1`), Base (`8453`), Arbitrum (`42161`), OP (`10`), and Polygon (`137`, native `POL`), confirm chain-scoped token names (`USDC`, `WETH`) and gas fee status (`Estimated by wallet` or supplied cap).
- **SIWE Login:** Verify domain matches the browser tab origin (`SIWE (EIP-4361)`).
