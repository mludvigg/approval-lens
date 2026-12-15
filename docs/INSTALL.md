# Approval Lens `v0.5.0-rc.1` — Closed Beta Installation Guide

> **Scope Warning:** This build (`Approval Lens — Sepolia Closed Beta`, `v0.5.0-rc.1`) is restricted to **Ethereum Sepolia (`chainId: 11155111`)** and must only be used with **disposable test wallets holding zero real funds**.

---

## 1. Verify the Release Candidate Archive

Before unpacking, verify that your `approval-lens-v0.5.0-rc.1.zip` archive (`218,018` bytes) matches the expected SHA-256 digest:

```text
9203ad8db67ad715de36272be55f866fa622ac665d35781687b7d6a84e326be7  approval-lens-v0.5.0-rc.1.zip
```

### macOS / Linux
```bash
shasum -a 256 -c SHA256SUMS.txt
# Expected output:
# approval-lens-v0.5.0-rc.1.zip: OK
```

### Windows (PowerShell)
```powershell
Get-FileHash .\approval-lens-v0.5.0-rc.1.zip -Algorithm SHA256
```

Do **not** install the archive if the SHA-256 hash differs.

---

## 2. Extract the Archive

Unpack `approval-lens-v0.5.0-rc.1.zip` into a dedicated permanent folder (Chrome reads unpacked extensions directly from disk):

```bash
mkdir -p ~/approval-lens-rc1
unzip approval-lens-v0.5.0-rc.1.zip -d ~/approval-lens-rc1
```

Confirm that `~/approval-lens-rc1/manifest.json` exists at the top level of the extracted directory.

---

## 3. Install in an Isolated Chrome Profile

1. Open Google Chrome or Chromium (`v122+` recommended) and create a **dedicated Closed Beta profile** (click your profile avatar in the top-right toolbar → **Add Chrome profile** → continue without signing in).
2. Install your wallet extension (e.g., MetaMask) in that dedicated profile using **only a newly created disposable Sepolia test wallet** (`0` real assets) and switch the active network to **Sepolia**.
3. Navigate to `chrome://extensions`.
4. Enable **Developer mode** (top-right toggle).
5. Click **Load unpacked** and select your extracted `~/approval-lens-rc1` directory.
6. Confirm the extension card shows:
   - **Name:** `Approval Lens — Sepolia Closed Beta`
   - **Version:** `0.5.0-rc.1`
   - **Permissions:** Storage only (`0` broad host permissions).
7. Pin the **`Optical O`** icon in the Chrome extensions toolbar puzzle menu.

---

## 4. Complete First-Run Onboarding

1. Click the **`Optical O`** toolbar icon to open the Approval Lens popup.
2. Review the disposable Sepolia test-wallet notice, check **"I confirm I am using a disposable Sepolia test wallet with no real funds."**, and click **Continue**.
3. Verify the popup displays **Sepolia protection enabled** and **Local only** privacy mode.
4. Reload any already-open Sepolia dApp tabs once so Approval Lens attaches its `document_start` provider hooks cleanly.

Next, see [TESTER_GUIDE.md](./TESTER_GUIDE.md) for test scenarios, known limitations, report export privacy, and feedback reporting.

---

## 5. Building Reproducibly from Source (Optional for Reviewers)

```bash
npm ci
npm run package:beta
npm run verify:beta
```

Running `npm run package:beta` regenerates `release/approval-lens-v0.5.0-rc.1.zip` deterministically with the identical SHA-256 digest above.
