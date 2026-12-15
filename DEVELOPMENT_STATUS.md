# Approval Lens `v0.5.0-rc.1` — Development Status

## Current Progress
**Milestones 1, 2, 3, and 4 are complete. The local `v0.5.0-rc.1` Sepolia Closed Beta Release Candidate is prepared and verified for independent security review.**

## Completed Milestones
- **Milestone 1 (Committed at `bcc4cf2`):** Security hardening, approved Optical Precision UI (`DESIGN.md`, Warm Oat Daytime & Nocturne, `Optical O` icons, original `APPROVAL LENS` wordmark), benchmark snapshot, and independent readiness review (`docs/reports/APPROVAL_LENS_RELEASE_READINESS_REVIEW.md`).
- **Milestone 2 (Committed at `9e07840`):** Split `--dev` (`dist/`) and `--beta` (`dist-beta/`) builds (`v0.5.0-rc.1`), method-level Sepolia network policy (`src/core/networkPolicy.ts`), server-side `PendingSessionStore` policy lock, `isPrivilegedExtensionPageSender` authorization, uniform 5-minute `INSPECTION_TTL_MS` lifecycle, `accountsChanged` / `chainChanged` / `disconnect` review invalidation + silent pre-handoff recheck, and disposable Sepolia test-wallet onboarding (`EN` / `PT-BR` / `ES`).
- **Milestone 3 (Product Acceptance — Completed):**
  - **Truthful External Query Accounting:** Session ABI cache hits (`status: 'cached'`) and locally rejected custom RPC URLs excluded from executed network query counts via `countExecutedExternalQueries` (`src/core/abiLookup.ts`, `src/ui/review/main.tsx`).
  - **Accessibility, WCAG 2.2 AA Contrast & Reduced Motion:** Light-theme secondary `--muted` refined to `#6B6359` (`5.17:1` AA on `--surface-subtle`, `5.54:1` AA on `--sheet-bg`); automated Playwright verification of `>= 4.5:1` contrast in Light & Nocturne Dark, keyboard-only navigation, `:focus-visible` outlines, and `prefers-reduced-motion: reduce`.
  - **Report-Export Privacy & Redaction:** `buildSanitizedReport` (`src/core/report.ts`) scrubs active/owner wallet addresses across decoded arguments, previews, sub-actions, self-transfers, findings, and logs, and strips URL paths/queries/fragments while preserving counterparty/contract addresses for triage.
  - **Multilingual Error & State Validation:** Verified `EN`, `PT-BR`, and `ES` strings across onboarding, expired sessions, interrupted reviews, Sepolia policy alerts, detail labels, and custom-RPC validation errors (`localizeRpcError`).
- **Milestone 4 (Release Engineering — Completed):**
  - **Reproducible Restricted-Beta Packaging (`npm run package:beta`):** Deterministic ZIP builder (`scripts/package-beta.mjs`) producing `release/approval-lens-v0.5.0-rc.1.zip` (`218,018` bytes, `SHA-256: 9203ad8db67ad715de36272be55f866fa622ac665d35781687b7d6a84e326be7`), `release/SHA256SUMS.txt`, and `release/package-manifest.json`.
  - **Distribution, Dependency & Permission Audit:** `16` audited files in `dist-beta/`, `permissions: ["storage"]` only (`0` `host_permissions`), `0` `npm audit --omit=dev` vulnerabilities, and `0` sourcemaps/credentials/agent-lab/retired-icon artifacts.
  - **Fresh-Profile Packaged Verification (`npm run verify:beta`):** Automated verification (`scripts/verify-packaged-beta.mjs`) confirming byte-for-byte deterministic ZIP SHA-256 across rebuilds, unpacking into an isolated directory, and validating onboarding, Sepolia approval, and Mainnet (`0x1`) hard-blocking in a completely fresh Chromium profile.
  - **Release Documentation:** Completed `CHANGELOG.md`, `docs/INSTALL.md`, `docs/TESTER_GUIDE.md`, and `docs/BETA_RELEASE_READINESS.md` (mirrored into `release/`).

## Verified Local Baseline (Dec 15, 2026)
- `npm run typecheck`: **Passed (`0` errors)**
- `npm test`: **81/81 passed** (`7` Vitest files)
- `npm run benchmark`: **64/64 exact verdicts** (`0/32` silent misses, `0/26` benign false alarms)
- `npm audit --omit=dev`: **0 vulnerabilities**
- `npm run build`: **Passed** (`dist/` + `dist-beta/`)
- `npm run test:e2e`: **16/16 passed** (`7/7` in `e2e/beta.spec.ts` + `9/9` in `e2e/extension.spec.ts`)
- `npm run verify:beta`: **Passed** (deterministic SHA-256 + fresh Chrome profile install from unzipped RC archive)

## Remaining Pre-Distribution Gates
1. **Milestone 5 — Independent Security Review:** Freeze local Milestone 3/4 checkpoint and conduct independent security & release review on `v0.5.0-rc.1` (`release/approval-lens-v0.5.0-rc.1.zip`).
2. **Separately Authorized Real MetaMask Acceptance:** Validate `release/approval-lens-v0.5.0-rc.1.zip` alongside real MetaMask in an isolated profile using a disposable Sepolia test wallet (historical Dec 8 runs are not claimed for `v0.5.0-rc.1`).
3. **Milestone 6 — Personal Walkthrough & Restricted Beta Cohort:** Complete personal hands-on check before inviting testers.

## Relevant Files
- Release Artifacts: `release/approval-lens-v0.5.0-rc.1.zip`, `release/SHA256SUMS.txt`, `release/package-manifest.json`
- Release Scripts: `scripts/build.mjs`, `scripts/package-beta.mjs`, `scripts/verify-packaged-beta.mjs`
- Release Docs: `CHANGELOG.md`, `docs/INSTALL.md`, `docs/TESTER_GUIDE.md`, `docs/BETA_RELEASE_READINESS.md`
- Milestone 3 Source & Tests: `src/core/abiLookup.ts`, `src/core/report.ts`, `src/core/i18n.ts`, `src/ui/styles.css`, `src/ui/popup/main.tsx`, `src/ui/review/main.tsx`, `tests/report-and-protocol.test.ts`, `tests/i18n.test.ts`, `e2e/beta.spec.ts`

## Next Action
Commit the local Milestone 3 & 4 Release Candidate checkpoint on `main`, then hand off `v0.5.0-rc.1` for **Milestone 5 (Independent Security Review)** and separately authorized disposable-wallet MetaMask acceptance.
