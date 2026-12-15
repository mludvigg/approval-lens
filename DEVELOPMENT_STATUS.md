# Approval Lens `v0.5.0-rc.1` — Development Status

## Current Progress
**Feature development is frozen. Milestones 1–4 and final packaged-RC real MetaMask Sepolia acceptance validation are complete.**

## Frozen Release Candidate Identity
- **Candidate Version:** `v0.5.0-rc.1` (`Approval Lens — Sepolia Closed Beta`)
- **Extension Source Commit:** `a249a4ca3e15b6decc630e34dae005b2b312e6ff` (`a249a4c`)
- **Packaged Archive:** `release/approval-lens-v0.5.0-rc.1.zip` (`218,025` bytes, `16` audited files)
- **Deterministic SHA-256 (`release/SHA256SUMS.txt`):** `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`

## Completed Milestones & Final Acceptance
- **Milestone 1 (`bcc4cf2`):** Security hardening, approved Optical Precision UI (`DESIGN.md`, Warm Oat Daytime & Nocturne, `Optical O`, original `APPROVAL LENS` wordmark), and release-readiness baseline.
- **Milestone 2 (`9e07840`):** Split `--dev` (`dist/`) and `--beta` (`dist-beta/`) builds, method-level Sepolia policy (`src/core/networkPolicy.ts`), server-side `PendingSessionStore` policy lock, `isPrivilegedExtensionPageSender` authorization, uniform 5-minute `INSPECTION_TTL_MS` lifecycle, `accountsChanged` / `chainChanged` / `disconnect` review invalidation + silent pre-handoff recheck, and disposable Sepolia test-wallet onboarding (`EN` / `PT-BR` / `ES`).
- **Milestone 3 & 4 (`fc20f70` + `a249a4c`):** Truthful cached-ABI query accounting (`countExecutedExternalQueries`), deep report-export wallet/URL redaction (`src/core/report.ts`), WCAG 2.2 AA contrast (`>= 4.5:1` Light & Dark) / keyboard / reduced-motion Playwright verification, headed-Chrome popup close reliability on `BLOCK`, deterministic ZIP packager (`npm run package:beta`), fresh-profile verifier (`npm run verify:beta`), `CHANGELOG.md`, `docs/INSTALL.md`, `docs/TESTER_GUIDE.md`, and `docs/BETA_RELEASE_READINESS.md`.
- **Final Real MetaMask `v13.60.0.0` Packaged-RC Acceptance (`npm run agents:metamask`):**
  - Co-loaded official MetaMask `v13.60.0.0` (`FIRST`) + unpacked `release/approval-lens-v0.5.0-rc.1.zip` (`SECOND`) in an isolated Chrome profile using disposable Sepolia test wallet `0x12DF61B7d14e0181a1Bd0e372CDe0c1eC22d5212` (`0` page errors).
  - Verified first-run onboarding, Optical Precision Control Center & `Settings ›` sub-view, Nocturne/Warm Oat theme switching, EIP-6963 discovery, live Sepolia `ALLOW` broadcast & confirmation in **Sepolia Block `#12343399`** (`tx: 0xc223809bd3c2033e32cefc097ba1ee5d6935d8b7dc2be259b92e15284ab884cd`, `nonce 10 → 11`), malicious unlimited drainer `BLOCK` (`4001`, `0` MetaMask prompts, `nonce 11`, `allowance 0`), and Sepolia-only restricted-network policy hard-blocking on both cross-chain Mainnet `Permit` and active Mainnet `0x1` (`Proceed to wallet` omitted, `4001`, `0` MetaMask prompts).
  - Artifact secret-hygiene scan: **`CLEAN (14 files + trace.zip verified)`** (`docs/reports/REAL_METAMASK_VALIDATION_REPORT.md`).

## Verified Local CI & Release Results (Dec 15, 2026)
- `npm run typecheck`: **Passed (`0` errors)**
- `npm test`: **81/81 passed** (`7` Vitest files)
- `npm run benchmark`: **64/64 exact verdicts** (`0/32` silent misses, `0/26` benign false alarms)
- `npm audit --omit=dev`: **0 vulnerabilities**
- `npm run build`: **Passed** (`dist/` + `dist-beta/`)
- `npm run test:e2e`: **16/16 passed** (`7/7` in `e2e/beta.spec.ts` + `9/9` in `e2e/extension.spec.ts`)
- `npm run verify:beta`: **Passed** (`SHA-256: eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`)
- `npm run agents:metamask`: **Passed** (`6/6` steps on unpacked `approval-lens-v0.5.0-rc.1.zip`)
- **Remote GitHub Actions CI:** Pending remote push (intentionally withheld until independent review & personal testing complete).

## Relevant Files
- Packaged RC & Checksums: `release/approval-lens-v0.5.0-rc.1.zip`, `release/SHA256SUMS.txt`, `release/package-manifest.json`
- Readiness & Acceptance Reports: `docs/BETA_RELEASE_READINESS.md`, `docs/reports/REAL_METAMASK_VALIDATION_REPORT.md`, `DEVELOPMENT_STATUS.md`
- Tester Docs & Changelog: `docs/INSTALL.md`, `docs/TESTER_GUIDE.md`, `CHANGELOG.md`

## Next Action
Proceed to **Milestone 5 (Independent Security & Release Review)** followed by **Milestone 6 (Personal Hands-On Testing)** before any external distribution or remote publication.
