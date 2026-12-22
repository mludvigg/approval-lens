# Approval Lens `v0.6.0-rc.1` — Development Status

## Internal QA · 2026-12-22

The local Mainnet RC candidate is #9a806c86 on `fix/round-3-review`, based on #20245e1c (`e025a5c`). The independent review used sanitized source #5f63e1b2. See [scope and recovery](docs/ARCHITECTURE.md), [report privacy](docs/HTML_EXPORTS.md) and [remaining gates](KNOWN_LIMITATIONS.md). The five founder checks on #5ce66200 have not been repeated on this candidate.

The root benchmark JSON files and corresponding documents are historical snapshots from December 18. The new [evaluation and calibration](benchmarks/9a806c86/) were run in a separate directory. The local evidence bundle records the source commit, toolchain, checksums and separate sanitized source identity.

## Historical candidate · 2026-12-18

**Feature freeze** on `feat/mainnet-rc` following `7054b87`. See the [founder checklist](FOUNDER_ACCEPTANCE_CHECKLIST.md) and [known limitations and release blockers](KNOWN_LIMITATIONS.md). Build **#48cd1b57** replaces the previously packaged #2fea2970. Use the [founder report](FOUNDER_FINE_TUNING_REPORT.md) for the acceptance matrix, wallet status, limitations and current screenshots. No distribution is authorized.

- Mainnet archive `release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip`, 262,339 bytes, 16 files, SHA-256 `0069b2ba9f6e736cea44f659a750a158cf441e0ce1b88b6204f9226614ec7d5e`.
- Local gates passed. Typecheck, 114/114 unit tests, 64/64 historical verdicts, 22/22 calibration checks, 28/28 browser tests, three build targets, production dependency audit and reproducible package checks.
- The live review separates submission, duration, current allowance and one-time transfer authority. Partial routes disqualify neutral notices. Arbitrum v2.1.2 has a scoped Across deposit decoder. See [architecture](docs/ARCHITECTURE.md).
- Frozen Sepolia `main` and tag `v0.5.0-rc.1` still resolve to `53097c4`. Its archive checksum is `eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`.
- Founder retest and independent security review remain pending. The manual GPv2 order and bridge settlement have no new execution evidence.

## Historical notes for #2fea2970

## Completed Mainnet Engineering & Calibration
- **Financial Centerpiece & Uncluttered Review Layout (`src/core/format.ts`, `src/core/i18n.ts`, `src/ui/review/main.tsx`, `src/ui/styles.css`):**
  - Elevated the verified numeric amount (`VALUE SENT TO CONTRACT`: large tabular `0.01 ETH`) alongside muted secondary output context (`→ min 29.5 USDC` when decoded, `Output unverified` when unverified — never fabricating market-price equivalences), fixed native-value detection when inner swap opcodes (e.g. `V4_SWAP`) remain undecoded, separated named contracts cleanly (`Contract` + `Address`), surfaced local registry reputation + qualified permissions, moved Solidity function names into `Transaction details +`, and converted `Technical evidence +` into a matching full-width drawer above a quiet `Local only · No EVM simulation` line.
- **Risk Communication Clarity (`src/core/i18n.ts`, `src/core/format.ts`, `src/ui/review/main.tsx`, `tests/calibration.test.ts`):**
  - Replaced generic alert-count verdict headers with qualified, plain-language conclusions across `EN`, `PT-BR`, and `ES`, excluded routine/limitation findings (`PARTIAL_PROTOCOL_DECODE`, `PAYABLE_CONTRACT_VALUE`, `INFO`) from security threat counts, paired partial Universal Router swaps with explicit `No high-risk indicators detected in the analyzed portions` + `Partial analysis` messaging without ever saying `"Safe"`, and guarded `UNANALYZED`, `CONTRACT_DEPLOYMENT`, `FOURBYTE_UNVERIFIED_GUESS`, anomaly findings, and `KNOWN_MALICIOUS` / `HIGH_RISK` requests against misleading reassurance.
- **Canonical Multi-Chain Protocol Registry Sync (`src/data/reputation.json` `2026.12.17-mainnet-v3`):**
  - Scoped `0x3fC9…7FAD` (`UniversalRouter v1.2`) strictly to `[1, 8453, 11155111]` and added verified `V1_2`, `V2`, `V2_1_1`, and `V2_1_2` Universal Router deployments across Ethereum Mainnet (including `0x23617e59A5925b2A4Bf75d73ff6711cD0b29De85`, Sourcify `#51203261`), Arbitrum One, Base, OP Mainnet, Polygon PoS, and Sepolia from official `Uniswap/universal-router/deploy-addresses/*.json`.
- **Local Universal Router `Commands.sol` Decoder (`src/core/decoders/universalRouter.ts`, `src/core/decoders/calldata.ts`):**
  - Decodes core inner commands (`V3_SWAP_EXACT_IN/OUT`, `V2_SWAP_EXACT_IN/OUT`, `WRAP_ETH`, `UNWRAP_WETH`, `SWEEP`, `TRANSFER`, `PERMIT2_TRANSFER_FROM`, `PERMIT2_PERMIT`, `PERMIT2_PERMIT_BATCH`, and partial `V4_SWAP`) locally with 0 external calls, elevating declared minimum output (`Declared min output`, never claiming simulated balance changes) and catching third-party output hijacks (`THIRD_PARTY_RECIPIENT`) or nested `PERMIT2_PERMIT` grants.
- **Uncertainty vs. Affirmative Danger & Honest Exposure/Gas UI (`src/core/calibration.ts`, `src/ui/review/main.tsx`, `src/core/i18n.ts`):**
  - Reserved crimson `btn-block-danger` (`"Block request (Recommended)"`) exclusively for `KNOWN_MALICIOUS`, `HIGH_RISK`, `CRITICAL` findings, and hard policy blocks (`isPolicyBlocked`); calibrated `REVIEW_NEEDED`, `PERMISSION_NOTICE`, and non-`HIGH` `UNANALYZED` controls to neutral buttons.
  - Added `PermissionExposureClass = 'UNCONFIRMED_PARTIAL'` so partially decoded or unverified calls never claim `"No ongoing allowance"`.
  - Distinguished `Gas limit` (`134,631 gas units (fee estimated by wallet)`) from monetary `Max gas fee cap` (`Up to … ETH`) when dApps omit fee price fields.
- **Progressive Disclosure & Optical Precision Refinements (`src/ui/review/main.tsx`, `src/ui/styles.css`, `src/core/format.ts`, `src/core/i18n.ts`):**
  - Preserved `<OpticalCrestWordmark />`, elevated verified protocol counterparties cleanly on swaps, replaced technical headers with decoded swap/approval intents (`Swap ETH for USDC`, `Approve USDC & swap` across `EN`/`PT-BR`/`ES`), trimmed repetitive intro copy via `buildCompactReviewLead`, clearly separated ERC-20 `until revoked` from Permit2 `expires …` permissions, kept all `CRITICAL`/`HIGH` and anomaly uncertainty findings expanded inline, and organized secondary gas limits, deadlines, operation steps, decoded parameters, and routine `INFO`/`MEDIUM` findings into an expandable `Transaction details +` CSS-grid drawer above `Technical evidence`.
- **Risk Calibration & Account-Context Hardening (`src/core/calibration.ts`, `src/inpage/index.ts`, `src/core/analyzer.ts`):**
  - Separated Counterparty Reputation, Permission Exposure, and Analysis Confidence (`simulationPerformed: false`), added `PERMISSION_NOTICE`, `SIGNER_CONTEXT_MISMATCH`, CAIP-25 per-scope account-change interrupts, and preserved all exposure findings and `CRITICAL` security controls.
- **Separate 4-Strata Calibration Benchmark (`src/benchmark/calibration.ts`, `scripts/run-calibration-benchmark.mjs`):**
  - Kept the 64-fixture historical baseline (`npm run benchmark`) intact (`64/64`) and expanded the separate 4-strata calibration benchmark to `18` scenarios (`npm run benchmark:calibration`, `docs/CALIBRATION_BENCHMARK.md`).

## Verified Local Baseline (Dec 17–18, 2026 — Build `#2fea2970`)
- `impeccable detect --json src/ui/review/main.tsx src/ui/styles.css`: **0 issues** (`[]`)
- `npm run typecheck`: **Passed (`0` errors)**
- `npm test`: **99/99 passed** (`10` Vitest files, including `tests/calibration.test.ts` `9/9`)
- `npm run benchmark`: **64/64 exact verdicts** (`0/32` silent misses, `0/26` standard benign false alarms)
- `npm run benchmark:calibration`: **18/18 passed** (`4/4` broad DeFi `PERMISSION_NOTICE`, `0/5` confirmed dangerous misses)
- `npm audit --omit=dev`: **0 vulnerabilities**
- `npm run build`: **Passed** (`dist/`, `dist-beta/`, and `dist-mainnet/` — `#2fea2970`)
- `npm run test:e2e`: **22/22 passed** (`7/7` `beta.spec.ts`, `9/9` `extension.spec.ts`, `6/6` `mainnet.spec.ts`)
- `npm run verify:mainnet`: **Passed** (`SHA-256: 62180b6e33de92b744f13f4686dca1d05f85fd4cd636bd88a57762cf1a5b93e8`, build `#2fea2970`)
- Frozen Sepolia Archive (`release/SHA256SUMS.txt`): **Verified `OK`** (`eca2527be417d16b9965efb2c484e253381f56b9c99613ff7e16d518bd9f9b09`)
