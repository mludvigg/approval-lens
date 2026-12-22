# Approval Lens · Round 4 Independent Evaluation Methodology

## 1. Purpose and Scope

Round 4 establishes an independent, deterministic, zero-budget evaluation harness for Approval Lens Mainnet RC (`v0.6.0-rc.1`, reference build `#9a806c86`, commit `f3e171a672e11f8e8fcc71f27922e7a48ec8c7e6`).

Approval Lens performs local-first static analysis of EVM wallet requests prior to wallet forwarding. It **does not** simulate full EVM execution and **cannot** guarantee that any transaction or signature is safe. This evaluation measures detection quality, warning calibration, decoding coverage, and safety boundaries without altering product rules before results are frozen.

## 2. Role Separation (Three Independent Agents)

1. **Agent A (`scripts/round4/agent-a-curate.mjs`) — Curadoria / Curation:**
   - Curates verifiable historical Web3 incidents (starting from `https://revoke.cash/exploits` and `https://revoke.cash/exploits/lifi-2024`) and legitimate DeFi controls.
   - Assigns ground-truth labels (`DANGEROUS`, `LEGITIMATE_STANDARD`, `LEGITIMATE_BROAD_PERMISSION`) **before** consulting Approval Lens.
   - Separates incident phases: `ORIGINAL_AUTHORIZATION`, `SUBSEQUENT_USAGE`, and `FUND_MOVEMENT`.
   - Classifies evidence honestly: `ORIGINAL_REQUEST`, `PARTIALLY_RECONSTRUCTIBLE`, `OBSERVABLE_CONSEQUENCE`, or `INSUFFICIENT`.
   - Excludes `OBSERVABLE_CONSEQUENCE` and `INSUFFICIENT` cases from the primary denominator with explicit reasons rather than fabricating missing fields.
   - Marks legitimate contracts that were later exploited (e.g., LI.FI Diamond 2024, SocketGateway 2024, SushiSwap RouteProcessor2 2023) with `legitimateContractLaterExploited: true` instead of retroactively labeling them malicious-from-inception.
   - Strips labels and rationale before passing blind inputs to Agent B.

2. **Agent B (`scripts/round4/agent-b-browser.mjs`) — Browser & Inspection Runner:**
   - Operates strictly blind to Agent A's expected labels.
   - Verifies the unpacked extension build against the 17-file SHA-256 manifest (`mainnet-9a806c86.sha256`), verifies the visible `#9a806c86` build ID in `popup.html`, confirms extension RPC and Sourcify/4byte lookups are OFF, and passes a control review before collecting data.
   - Enforces **two strictly separated tracks**:
     - **Track 1 (`LIVE_PRODUCTION_DAPP`):** Strictly allowlisted official origins only (`https://revoke.cash`, `https://swap.cow.fi`, `https://app.uniswap.org`, `https://stake.lido.fi`), keyless read-only provider, zero signing/broadcasting, separated RPC counters (`providerRpcCount` vs `extensionExternalQueryCount`).
     - **Track 2 (`HISTORICAL_INCIDENT_REPLAY`):** Uses only Agent A's blind public data on a local loopback adapter (`BROWSER_ADAPTER`) without spoofing the incident's original web origin, preserving `missingFields`. Cases that cannot be replayed in browser UI run in `DECODER_ONLY` mode and are reported separately from browser metrics.
   - Always stops at Block/Cancel and asserts `realSignatures === 0`, `realBroadcasts === 0`, and `forwardedToWalletCount === 0`.
   - Never loads `.env`, never accesses personal wallets, never contacts external LLMs, and never visits active phishing sites or interacts with malicious contracts.

3. **Agent C (`scripts/round4/agent-c-evaluate.mjs`) — Independent Evaluator:**
   - Joins Agent A's prior labels with Agent B's blind observations.
   - Reports all metrics with explicit numerators and denominators:
     - Explicit danger detection (`HIGH_RISK` or `KNOWN_MALICIOUS`) on evaluable dangerous cases.
     - Dangerous cases rated `UNDERSTOOD` or `PERMISSION_NOTICE` (listed individually).
     - `REVIEW_NEEDED` and `UNANALYZED` reported separately (never counted as explicit danger detection).
     - Strong alerts on legitimate controls, distinguishing real broad exposure (`LEGITIMATE_BROAD_PERMISSION`) from false positives on standard controls (`LEGITIMATE_STANDARD`).
     - Decoding coverage, category breakdown, incident breakdown, excluded cases & reasons, Track 1 reachability, separated query counters, and agent-chosen blocks vs extension explicit detections.

## 3. Freezing & Generalization Rule

Evaluation results are frozen before proposing any product changes. If any Round 4 case is later used to adjust detection rules, it becomes a known regression fixture and cannot be reused to measure out-of-sample generalization.

## 4. Sanitization & Privacy Policy

Before any output is written to tracked files or transferred out of the disposable VM:
- Non-public EOA/victim addresses are redacted.
- Reusable 65-byte ECDSA signatures and secret keys are stripped.
- Local user home paths and private RPC URLs/API keys are redacted.
- Raw browser profiles, unreviewed screenshots, traces, and private manifests remain outside Git (`.gitignore`).
