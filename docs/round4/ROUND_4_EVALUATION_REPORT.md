# Approval Lens · Round 4 Independent Evaluation Report

> **Important methodological notice:** Static analysis does **not** simulate full EVM execution and cannot guarantee that any transaction or signature is safe. Historical incident replays (`Track 2`) are reported strictly separately from live production dApp sessions (`Track 1`). An agent clicking Block/Cancel is **not** counted as an explicit security detection by Approval Lens.

## 1. Execution Identity & Environment

| Field | Observed Value |
|---|---|
| Build Verified | `#9a806c86` (17/17 SHA-256 files verified) |
| Visible Build ID (Popup) | `#9a806c86` (manifest `0.6.0`) |
| Execution Host | `darwin` (headless Chromium) |
| Extension RPC / ABI Lookup | RPC `OFF` · Sourcify/4byte `OFF` |
| Control Review Preflight | Verdict `UNDERSTOOD`, forwarded `0` |
| Evaluated At | `2026-12-22T19:37:47.121Z` |

## 2. Safety & Privacy Counters

| Counter | Observed |
|---|---:|
| Real signatures | **0** |
| Real broadcasts | **0** |
| Requests forwarded past Approval Lens to wallet | **0** |
| Extension external network queries | **0** |
| Test provider read-only RPC queries | **0** |
| Collector offline queries | **0** |

## 3. Track 1 — Live Production dApps (Allowlisted Official Origins)

- Attempted official dApps: **4**
- Live wallet-initiated review prompts reached: **0/4**

| ID | dApp | Origin | Status | Review Reached | Provider RPC | Ext Queries | Notes |
|---|---|---|---|---|---:|---:|---|
| `R4-LIVE-01` | Revoke.cash | `https://revoke.cash/` | `REACHED_READ_ONLY_NO_WALLET_PROMPT` | No | 0 | 0 | Official dApp loaded in keyless read-only browser without MetaMask or funded account; wallet-initiated transaction review requires interactive user/wallet session on the Windows 10 VM. |
| `R4-LIVE-02` | CoW Swap | `https://swap.cow.fi/` | `REACHED_READ_ONLY_NO_WALLET_PROMPT` | No | 0 | 0 | Official dApp loaded in keyless read-only browser without MetaMask or funded account; wallet-initiated transaction review requires interactive user/wallet session on the Windows 10 VM. |
| `R4-LIVE-03` | Uniswap | `https://app.uniswap.org/` | `REACHED_READ_ONLY_NO_WALLET_PROMPT` | No | 0 | 0 | Official dApp loaded in keyless read-only browser without MetaMask or funded account; wallet-initiated transaction review requires interactive user/wallet session on the Windows 10 VM. |
| `R4-LIVE-04` | Lido | `https://stake.lido.fi/` | `REACHED_READ_ONLY_NO_WALLET_PROMPT` | No | 0 | 0 | Official dApp loaded in keyless read-only browser without MetaMask or funded account; wallet-initiated transaction review requires interactive user/wallet session on the Windows 10 VM. |

## 4. Track 2 — Historical Incident Replay & Legitimate Controls

### 4.1 Primary Metrics (Explicit Numerators / Denominators)

| Metric | Combined Track 2 | Browser Adapter (`#9a806c86`) | Decoder-Only (`analyzeRequest`) |
|---|---|---|---|
| Explicit danger detection (`HIGH_RISK` / `KNOWN_MALICIOUS`) | **22/22** (100%) | 21/21 (100%) | 1/1 (100%) |
| Dangerous cases rated `REVIEW_NEEDED` (uncertainty, NOT explicit danger) | 0/22 | 0/21 | 0/1 |
| Dangerous cases rated `UNANALYZED` | 0/22 | 0/21 | 0/1 |
| Dangerous cases rated `UNDERSTOOD` or `PERMISSION_NOTICE` | **0/22** | 0/21 | 0/1 |
| False positives on standard legitimate controls | **0/6** | 0/6 | 0/0 |
| Strong alerts on broad legitimate permissions (real broad exposure) | 2/6 | 1/5 | 1/1 |
| `PERMISSION_NOTICE` on broad legitimate permissions | 4/6 | 4/5 | 0/1 |
| Decoding coverage | 34/34 (100%) | 32/32 | 2/2 |
| Agent-chosen blocks vs Extension explicit danger detections | 32 blocked / 24 explicit | 32 / 22 | 0 / 2 |

### 4.2 Dangerous Cases Rated `UNDERSTOOD` or `PERMISSION_NOTICE`

- None (`0/22`).

### 4.3 Broad Legitimate Permissions Receiving Strong Alerts (Distinguished from False Positives)

- `R4-LEGIT-11` (`lifi-2024`): **HIGH_RISK** — LI.FI 2024 — original unlimited USDC approve to LI.FI Diamond (legitimate contract later exploited) *(legitimate contract later exploited)*
- `R4-LEGIT-12` (`sushi-rp2-2023`): **HIGH_RISK** — SushiSwap RouteProcessor2 2023 — original unlimited WETH approve (legitimate contract later exploited) *(legitimate contract later exploited)*

### 4.4 Breakdown by Category

| Category | Curated | Executed | Excluded | Verdicts |
|---|---:|---:|---:|---|
| `DANGEROUS_ERC20_APPROVAL` | 8 | 6 | 2 | HIGH_RISK: 5, KNOWN_MALICIOUS: 1 |
| `PERMIT_OR_PERMIT2` | 8 | 6 | 2 | HIGH_RISK: 6 |
| `NFT_PERMISSION` | 6 | 5 | 1 | HIGH_RISK: 5 |
| `BATCHED_OPERATION` | 6 | 5 | 1 | HIGH_RISK: 5 |
| `LEGITIMATE_CONTROL` | 12 | 12 | 0 | UNDERSTOOD: 3, REVIEW_NEEDED: 3, PERMISSION_NOTICE: 4, HIGH_RISK: 2 |

## 5. Excluded Cases (Not in Primary Denominator)

Total excluded: **6/40**

| Case ID | Incident | Group | Evidence Level | Phase | Exclusion Reason |
|---|---|---|---|---|---|
| `R4-ERC20-EX01` | `lifi-2024` | `DANGEROUS_ERC20_APPROVAL` | `OBSERVABLE_CONSEQUENCE` | `SUBSEQUENT_USAGE` | Subsequent attacker-submitted exploit transaction calling GasZipFacet (0xf28A...e534) to sweep pre-existing approvals; not a victim wallet prompt inspectable at exploit time. |
| `R4-ERC20-EX02` | `socket-2024` | `DANGEROUS_ERC20_APPROVAL` | `OBSERVABLE_CONSEQUENCE` | `SUBSEQUENT_USAGE` | Attacker-initiated drain abusing previously granted allowances to SocketGateway (0x3a23F943...); no victim wallet request occurs during the exploit transaction. |
| `R4-PERMIT-EX01` | `offchain-permit-drainer-archive-gap` | `PERMIT_OR_PERMIT2` | `INSUFFICIENT` | `FUND_MOVEMENT` | Only the final fund movement is cited publicly without the original EIP-712 typed-data payload or dApp origin; excluded to avoid fabricating fields. |
| `R4-PERMIT-EX02` | `permit2-fund-movement-only` | `PERMIT_OR_PERMIT2` | `OBSERVABLE_CONSEQUENCE` | `FUND_MOVEMENT` | On-chain transferFrom is an observable consequence after off-chain Permit2 signing; excluded from primary denominator. |
| `R4-NFT-EX01` | `nft-sweep-consequence-only` | `NFT_PERMISSION` | `OBSERVABLE_CONSEQUENCE` | `FUND_MOVEMENT` | Only the final attacker-initiated NFT transfer is observable; excluded from primary denominator. |
| `R4-BATCH-EX01` | `eip5792-missing-offchain-bundle` | `BATCHED_OPERATION` | `INSUFFICIENT` | `SUBSEQUENT_USAGE` | On-chain bundler transaction does not preserve the original wallet_sendCalls RPC request or dApp origin; excluded from primary denominator. |

## 6. Known Limitations & Pending Validation

- Historical incident replays (`Track 2`) run on a local loopback adapter without spoofing the original web domain; missing fields (e.g., `originalWebOrigin`) are preserved explicitly.
- Live production dApp interactive wallet-prompt validation on the disposable Windows 10 Linux VM (headed Chromium) remains pending execution on the desktop host.
- Round 3 pending items (CoW Swap form vs Permit comparison, Arbitrum V4 route, and bridge destination delivery proof) are only counted when directly observed; none were fabricated or forced.
- Static decoding does not simulate EVM state transitions or guarantee contract safety.
