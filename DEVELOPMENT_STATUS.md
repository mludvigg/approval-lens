# Approval Lens `v0.5.0-rc.1` — Development Status

## Current Progress
**Milestones 1 and 2 are complete with a clean, passing local test baseline.**
- **Milestone 1 (Preserved in Git at `bcc4cf2`):** Security hardening, Optical Precision UI (`DESIGN.md`, Warm Oat Daytime & Nocturne themes, `Optical O` icons, original `APPROVAL LENS` wordmark), benchmark evidence, and independent release-readiness review (`docs/reports/APPROVAL_LENS_RELEASE_READINESS_REVIEW.md`).
- **Milestone 2 (`v0.5.0-rc.1` Restricted-Beta Engineering — Completed in Working Tree):** All partial changes from the interrupted session were preserved and finished without altering the approved visual identity or expanding Agent Lab scope.

## Completed Tasks (Milestones 1 & 2)
- **Separated Dev vs. Restricted Sepolia Beta Distributions:** `npm run build:dev` (`dist/`, `__SEPOLIA_BETA__ = false`) and `npm run build:beta` (`dist-beta/`, `__SEPOLIA_BETA__ = true`), both run by `npm run build` (`v0.5.0-rc.1`).
- **Enforced Method-Level Sepolia Network Policy:** `withinSepoliaPolicy` (`src/core/networkPolicy.ts`) blocks non-Sepolia wallets, cross-chain `eth_sendTransaction` / `wallet_sendCalls` / `EIP-712` / `EIP-7702` payloads, and unbound raw `personal_sign` / `eth_sign` digests before optional enrichment in `--beta`, backed by server-side `PendingSessionStore` policy lock and non-overridable review UI (`Proceed to wallet` suppressed + policy `role="alert"`).
- **Privileged Extension-Page Sender Authorization:** `isPrivilegedExtensionPageSender` enforced across `SUBMIT_DECISION`, `GET_PENDING_INSPECTION`, `ACKNOWLEDGE_BETA`, `GET_STATE`, `UPDATE_SETTINGS`, and `CLEAR_HISTORY` (rejecting content-script web renderers, wrong UI pages, and mismatched/ambiguous `review.html?id=...` query parameters).
- **Uniform 5-Minute Session Expiration (`INSPECTION_TTL_MS = 300,000 ms`):** Coordinated `expiresAt` across `inpage`, `content`, and `background` (`PendingSessionStore` pending reads, live waiters, decision submission, and MV3 service-worker cold-restart recovery).
- **Wallet Account / Network / Connection Change Invalidation:** Live `accountsChanged`, `chainChanged`, and `disconnect` listeners in `src/inpage/index.ts` emit `CANCEL_INSPECTION` over the private `MessageChannel`, resolving `4001` (`0` wallet calls) and displaying an interrupted `role="alert"` in `review.html`; silent pre-handoff `eth_chainId` + `eth_accounts` recheck blocks unannounced account/network switches right before forwarding to the wallet.
- **Disposable Sepolia Test-Wallet Onboarding:** Popup-first and review-first acknowledgment gate (`ACKNOWLEDGE_BETA`, `EN` / `PT-BR` / `ES`) persisted in `chrome.storage.local` and enforced server-side in `SUBMIT_DECISION` before any `ALLOW` decision in `--beta`.

## Verified Local Test Baseline (Dec 15, 2026)
- `npm run typecheck` (`tsc --noEmit`): **Passed (0 errors)**
- `npm test` (`vitest run`): **78/78 passed** across 7 test files (including 34 security-hardening & restricted-beta boundary tests)
- `npm run benchmark`: **64/64 exact verdict matches** (`0/32` silent misses, `0/26` standard benign false alarms)
- `npm run build`: **Passed** (`dist/` development + `dist-beta/` restricted Sepolia Closed Beta)
- `npm run test:e2e` (`playwright test`): **15/15 passed** (`6/6` restricted-beta E2E scenarios in `e2e/beta.spec.ts` + `9/9` MV3 security/UI E2E scenarios in `e2e/extension.spec.ts`)

## Remaining Blockers Before Closed Beta Distribution (Milestones 3 & 4)
1. **Git Checkpoint for Milestone 2:** Commit the verified Milestone 2 changes on `main`.
2. **Milestone 3 — UX & Product Acceptance:**
   - Fix cached Sourcify ABI hit counting in privacy query summary (`src/core/abiLookup.ts` / `src/ui/review/main.tsx`).
   - Verify WCAG AA contrast (`>= 4.5:1` on secondary light-theme text against technical evidence surface), keyboard focus, and reduced-motion behavior.
   - Audit exported JSON/HTML report redaction (`src/core/report.ts`) and error-state localization across `EN` / `PT-BR` / `ES`.
3. **Milestone 4 — Release Engineering:**
   - Reproducible restricted-beta ZIP packaging (`dist-beta/`), SHA-256 checksum generation, bundle/permission audit, fresh-profile packaged install test, `CHANGELOG.md`, tester installation guide, and `BETA_RELEASE_READINESS.md`.

## Relevant Files
- Review & Status: `docs/reports/APPROVAL_LENS_RELEASE_READINESS_REVIEW.md`, `DEVELOPMENT_STATUS.md`
- Build & Policy: `package.json`, `public/manifest.json`, `scripts/build.mjs`, `src/core/networkPolicy.ts`, `src/core/analyzer.ts`
- Bridge & Background: `src/shared/protocol.ts`, `src/inpage/index.ts`, `src/content/index.ts`, `src/background/securityGuards.ts`, `src/background/index.ts`
- UI & Localization: `src/core/types.ts`, `src/core/format.ts`, `src/core/i18n.ts`, `src/ui/popup/main.tsx`, `src/ui/review/main.tsx`, `src/ui/styles.css`
- Verification: `tests/security-hardening.test.ts`, `e2e/beta.spec.ts`, `e2e/extension.spec.ts`

## Next Action
Commit a clean Milestone 2 Git checkpoint, then proceed to **Milestone 3 (Final UX, contrast, privacy-counting & export acceptance)** and **Milestone 4 (Reproducible RC ZIP packaging, checksums & tester documentation)**.
