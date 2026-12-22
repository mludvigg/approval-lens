# Known limitations · Mainnet RC v0.6.0-rc.1

## Internal QA · #9a806c86 · 22 December 2026

Founder acceptance and independent security sign-off remain release blockers. External distribution remains on hold. The [current scope](docs/ARCHITECTURE.md) describes site access, message privacy, recovery and residual risk.

The Permit2 SignatureTransfer blocker below describes #48cd1b57. The [decoder](src/core/decoders/typedData.ts) already separated `PermitBatchTransferFrom` items in #20245e1c. The [Chromium regression](e2e/mainnet.spec.ts) verifies both orders of 1.2 USDC and maximum WETH on the reference and current builds. The review shows the capped amount and emphasizes unlimited WETH. JSON and HTML retain both amounts and HIGH_RISK. The [decoder and report tests](tests/post-html.test.ts) also cover incomplete items. This specific blocker is closed for the tested formats. Older incomplete reports cannot recover missing fields. Live behavior and Permit2 internal allowances remain unverified.

## Historical founder checkpoint · #48cd1b57

**Feature freeze · 18 December 2026 · Local founder acceptance only.** The [founder report](FOUNDER_FINE_TUNING_REPORT.md) records 114 unit, 64 historical, 22 calibration and 28 browser checks passing. The [Sepolia cancellation record](docs/reports/founder/test10.txt) covers a disposable MetaMask account on a controlled site. Live Mainnet acceptance and independent security review remain open.

## Release decisions

| Area | Classification | Reason and acceptance boundary |
|---|---|---|
| Founder acceptance | **RELEASE BLOCKER** | The [manual checklist](FOUNDER_ACCEPTANCE_CHECKLIST.md) is pending on this build. Record variants and unreachable steps separately. Investigate any bypass of a supported review, incorrect grant, changed wallet payload, misleading certainty or sensitive export before distribution. |
| Independent security review | **RELEASE BLOCKER** | Controlled test results cannot establish end-to-end safety. Review interception, account and network binding, decision handling, decoding, privacy and outstanding findings before external distribution. |
| Permit2 multi-token SignatureTransfer | **RELEASE BLOCKER** | Open review item. The [typed-data decoder](src/core/decoders/typedData.ts) uses the first item's token and amount for `PermitBatchTransferFrom`, while the unlimited flag covers any item. A [single-amount summary](src/core/format.ts) could omit another asset or attribute its scope to the first token. Resolve whether the review accurately communicates all material exposure before release. This is a source observation, pending independent verification. No live incident was observed. |
| Universal Router V4 | **ACCEPTABLE BETA LIMITATION** | The [router decoder](src/core/decoders/universalRouter.ts) identifies V4 subplans and may count actions. It cannot establish every hop, hook, recipient or output. Show unresolved commands and uncertainty. Separately decoded grants still matter. |
| Cross-chain requests | **ACCEPTABLE BETA LIMITATION** | Supported Across deposits can carry declared destination fields. Router command `0x40` is scoped to the verified Arbitrum v2.1.2 deployment. Other routes may leave even the destination unknown. A source request cannot establish relay, final execution, fees paid, delivery or refund. |
| Permit2 internal allowances | **ACCEPTABLE BETA LIMITATION** | A direct ERC-20 allowance read concerns a specific owner, token, spender and network. It cannot establish Permit2's internal router allowance, expiration, nonce or aggregated batch state. Display requested permissions separately. Unavailable state must stay unknown. |
| CoW GPv2 orders | **ACCEPTABLE BETA LIMITATION** | Supported typed orders expose sell/buy assets and quantities, receiver, validity and selected fee fields. The observed USDC permit was a separate request. A live follow-on order remains unverified. No claim about the final fill or settlement is supported. Never sign a permit to reach this test. |
| Static analysis | **ACCEPTABLE BETA LIMITATION** | ABI decoding, local metadata and optional RPC reads describe intent and observations at one point in time. They cannot predict state changes, execution success, actual output or future proxy behavior. `UNDERSTOOD` describes the analyzed request. No EVM simulation runs. |
| Wallet-internal actions | **ACCEPTABLE BETA LIMITATION** | Coverage starts at supported dApp-to-provider requests. Wallet-generated smart-account upgrades, follow-on authorizations, native sends and proprietary transports can fall outside that boundary. Review each wallet prompt independently. A prior review covers only its own request. |
| Localization | **FUTURE IMPROVEMENT** | Aave received visual checks in EN, PT-BR and ES across both Warm Oat themes. Other routes have less visual coverage. Registry descriptions, technical fallbacks and HTML report labels can remain English. Escalate any translation that changes an amount, duration, risk or decision. |
| Protocol registry and metadata | **ACCEPTABLE BETA LIMITATION** | Snapshot `2026.12.18-mainnet-v4` can age as deployments, implementations and token metadata change. Recognition is scoped to a chain and role. Recheck [deployment sources](docs/ARCHITECTURE.md) when updating the registry. A label alone cannot establish trust or cancel a finding. |
| Browser and wallet compatibility | **ACCEPTABLE BETA LIMITATION** | Acceptance targets desktop Chrome MV3 and MetaMask. Evidence includes controlled Chromium tests and MetaMask 13.60.0 on Sepolia. EIP-1193, EIP-6963 or MetaMask Connect support cannot establish parity across versions, other browsers, mobile, Rabby, Coinbase Wallet or Rainbow. These combinations lack equivalent live validation. |

The multi-token review item is separate from the single-token approvals below. The freeze preserves the implementation, thresholds, dependencies and Optical Precision identity in both Warm Oat themes. Record findings before considering production changes.

## Why two recognized broad permissions remain HIGH_RISK

The [calibration results](docs/CALIBRATION_BENCHMARK.md) contain five legitimate broad-permission fixtures. Three qualify for `PERMISSION_NOTICE`. Two require a stronger warning. Neither of these two fixtures matched an independent malicious indicator. Identity, exposure and analysis confidence answer different questions.

### CoW Swap · CAL-COW-PERMIT

**Material permission exposure alone.** The decoded EIP-2612 permit grants GPv2VaultRelayer unlimited USDC if submitted. This can cover future balances until changed or revoked, subject to contract behavior. The signature deadline limits submission. A long submission window adds context. The high finding is `GASLESS_PERMIT_UNLIMITED`, outside the [notice eligibility rules](src/core/calibration.ts). There is no missing decode in this fixture. An optional RPC observation about the USDC proxy is a separate caution.

The review identifies a recognized protocol, the persistent unlimited amount, spender and submission deadline. It recommends blocking. A claim of confirmed malicious activity would overstate the evidence.

### Uniswap Arbitrum batch · CAL-DEFI-01

**Material permission exposure plus incomplete decoding.** The batch grants unlimited USDC to Permit2 until changed or revoked, then a maximum Permit2 allowance to Universal Router with a separate expiry. Both produce high findings. The final `execute` command has malformed input for opcode `0x00`. The medium `PARTIAL_PROTOCOL_DECODE` finding prevents a neutral notice. No independent recipient, malicious-address or network finding drove this result.

The review lists the grants separately, flags unresolved execution and recommends blocking. The legacy finding ID `MULTICALL_HIDDEN_UNLIMITED_APPROVAL` describes a grant inside a batch and establishes no intent to conceal it. [Before/after evidence](docs/reports/founder/deltas.json) shows the same findings when this verdict moved from notice to high. The separate two-step V4 case `CAL-V4-TWO` belongs to the ambiguous group. Partial decoding by itself typically calls for review.

**What the founder should see.** The [headline](src/core/i18n.ts) describes broad or unverified access. Details explain the exposure, recognition and limits of the analysis. [Decision controls](src/ui/review/main.tsx) recommend Block for high risk. A mandatory danger acknowledgment is reserved for critical findings or a known malicious match. Neither high-risk case requires a wallet handoff for acceptance.
