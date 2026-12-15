# Approval Lens `v0.6.0-rc.1` — Development Status

## Current Progress
**Full Mainnet Migration (`v0.6.0-rc.1`, Mainnet Release Candidate) is complete on branch `feat/mainnet-rc`, with the frozen `v0.5.0-rc.1` Sepolia Closed Beta preserved untouched on `main` (`53097c4`, tag `v0.5.0-rc.1`) and in `release/`.**

## Release Identities
1. **Mainnet Release Candidate (`v0.6.0-rc.1` — Branch `feat/mainnet-rc`):**
   - **Packaged Archive:** `release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip` (`228,755` bytes, `16` audited files)
   - **Deterministic SHA-256 (`release-mainnet/SHA256SUMS.txt`):** `49a31fd773e1d04acbdb52c668d49ae6e690361025690457dc36d99a96fa4a80`
   - **Built Directory:** `dist-mainnet/` (`Approval Lens — Mainnet RC`, `permissions: ["storage"]`)
2. **Preserved Sepolia Closed Beta (`v0.5.0-rc.1` — `main` @ `53097c4`, Tag `v0.5.0-rc.1`):**
   - **Packaged Archive:** `release/approval-lens-v0.5.0-rc.1.zip` (`218,025` bytes)
   - **Checksum (`release/SHA256SUMS.txt`):** `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09` (Verified `OK`)

## Completed Mainnet Engineering & Fixes
- **Network Registry & Native Currencies (`src/core/networks.ts`, `src/core/rpc.ts`, `src/core/format.ts`):** Explicit verified support for Ethereum (`1`, `ETH`), Base (`8453`, `ETH`), Arbitrum One (`42161`, `ETH`), OP Mainnet (`10`, `ETH`), Polygon PoS (`137`, `POL`), and Sepolia (`11155111`, `ETH`), plus explicit `UNVERIFIED_NETWORK` disclosure on unlisted chains.
- **Protocol Coverage & Mainnet Policy (`src/core/decoders/`, `src/core/networkPolicy.ts`, `src/core/analyzer.ts`, `src/data/reputation.json`):** Chain-scoped contracts & decoders for Uniswap, Aave v3, Lido (`wstETH` local + `stETH.submit` Sourcify/proxy), CoW Protocol, Revoke.cash (`REVOKING_FLAGGED_SPENDER` prevents false `KNOWN_MALICIOUS` on `approve(0)`), and canonical L1/Across bridges; added `TX_CHAIN_MISMATCH`, `EIP712_MISSING_CHAIN_ID`, `SIWE_DOMAIN_MISMATCH`, `EXCESSIVE_GAS_FEE`, and `THIRD_PARTY_RECIPIENT`.
- **All 5 Sepolia Testing Observations Addressed:**
  1. Preserved non-zero fractional micro-amounts (`< 0.000001 ETH`/`POL`) and normalized `0X` / numeric value parsing (`0.0000001 ETH` / `POL` never truncates to `0`).
  2. Detected omitted-`to` bytecode (`0x60806040...`) as `CONTRACT_DEPLOYMENT` (`CREATE`), skipping Sourcify/selector lookup.
  3. Confirmed zero addresses were never fabricated by fallbacks and added explicit `ZERO_ADDRESS_INTERACTION` flagging.
  4. Deduplicated redundant `Recipient` / `Target contract` rows in `src/ui/review/main.tsx`.
  5. Added honest `Max gas fee` (`Estimated by wallet` vs. dApp-supplied max fee cap + excessive gas-fee detection).
- **Optical Precision UI & Mainnet Onboarding (`src/ui/popup/main.tsx`, `src/ui/review/main.tsx`, `src/core/i18n.ts`):** Preserved Warm Oat Daytime & Nocturne, `Optical O`, original `APPROVAL LENS` wordmark, and sticky footer; added Mainnet risk-scope onboarding (`EN` / `PT-BR` / `ES`) enforced server-side before `ALLOW`.

## Verified Local Baseline (Dec 15, 2026)
- `npm run typecheck`: **Passed (`0` errors)**
- `npm test`: **86/86 passed** (`8` Vitest files, including `tests/mainnet-migration.test.ts`)
- `npm run benchmark`: **64/64 exact verdicts** (`0/32` silent misses, `0/26` standard benign false alarms)
- `npm audit --omit=dev`: **0 vulnerabilities**
- `npm run build`: **Passed** (`dist/`, `dist-beta/`, and `dist-mainnet/`)
- `npm run test:e2e`: **19/19 passed** (`7/7` `beta.spec.ts`, `9/9` `extension.spec.ts`, `3/3` `mainnet.spec.ts`)
- `npm run verify:mainnet`: **Passed** (`SHA-256: 49a31fd773e1d04acbdb52c668d49ae6e690361025690457dc36d99a96fa4a80`, fresh Chrome profile verified)
- Frozen Sepolia Archive (`release/SHA256SUMS.txt`): **Verified `OK`** (`eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`)

## Remaining Release Blockers & Next Action
1. **Independent Security & Release Review** of `feat/mainnet-rc` (`release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip`).
2. **Controlled Founder Live Wallet Testing** with real MetaMask / dApp frontends on Mainnet & L2s (keyless/manual review first; no autonomous signing).
3. Update `docs/ARCHITECTURE.md` / `docs/THREAT_MODEL.md` sync if needed post-review before any public distribution or remote push.
