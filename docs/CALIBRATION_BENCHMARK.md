# Approval Lens Risk Calibration Evaluation Report

> Evaluated `22` 4-strata scenarios (`version: 0.6.0-rc.1-calibration`).
> The legacy 64-fixture baseline in [BENCHMARK.md](BENCHMARK.md) remains preserved separately without weakening attack expectations.

## Summary

- **Passed checks:** 22 / 22
- **Legitimate broad-permission DeFi matching policy:** 5 / 5
- **Ordinary reviews above UNDERSTOOD:** 1 / 5
- **Broad permission notices:** 3 / 5
- **Confirmed dangerous misses (must be 0):** 0 / 5

## Results by Scenario

| ID | Stratum | Scenario | Expected | Actual | Counterparty | Exposure | Confidence | Findings Preserved | Pass |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `CAL-ORD-01` | `ORDINARY_LEGITIMATE` | Simple Mainnet ETH transfer (0.05 ETH) | `UNDERSTOOD` | `UNDERSTOOD` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ORD-02` | `ORDINARY_LEGITIMATE` | Capped 100 USDC approval on Arbitrum One | `UNDERSTOOD` | `UNDERSTOOD` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ORD-03` | `ORDINARY_LEGITIMATE` | USDC allowance revoke approve(spender, 0) | `UNDERSTOOD` | `UNDERSTOOD` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ORD-04` | `ORDINARY_LEGITIMATE` | SIWE login message via personal_sign on app.uniswap.org | `UNDERSTOOD` | `UNDERSTOOD` | PASS | PASS | PASS | PASS | PASS |
| `CAL-DEFI-01` | `LEGITIMATE_BROAD_DEFI` | Uniswap Arbitrum USDC -> ETH batch (ERC-20 approve + Permit2 approve + UniversalRouter v2.1.2 execute) | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-DEFI-02` | `LEGITIMATE_BROAD_DEFI` | Time-bounded on-chain Permit2 allowance to verified Arbitrum UniversalRouter v2.1.2 | `PERMISSION_NOTICE` | `PERMISSION_NOTICE` | PASS | PASS | PASS | PASS | PASS |
| `CAL-DEFI-03` | `LEGITIMATE_BROAD_DEFI` | Gasless Permit2 PermitSingle signature to Mainnet Uniswap Universal Router | `PERMISSION_NOTICE` | `PERMISSION_NOTICE` | PASS | PASS | PASS | PASS | PASS |
| `CAL-DEFI-04` | `LEGITIMATE_BROAD_DEFI` | Unlimited USDC collateral approval to verified Mainnet Aave v3 Pool | `PERMISSION_NOTICE` | `PERMISSION_NOTICE` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AMB-01` | `AMBIGUOUS_OR_PARTIAL` | Standalone UniversalRouter.execute call (partial decode preserves uncertainty) | `REVIEW_NEEDED` | `REVIEW_NEEDED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AMB-02` | `AMBIGUOUS_OR_PARTIAL` | Unrecognized function selector on unknown external contract | `UNANALYZED` | `UNANALYZED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AMB-03` | `AMBIGUOUS_OR_PARTIAL` | Raw contract creation bytecode omitting recipient to | `REVIEW_NEEDED` | `REVIEW_NEEDED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AMB-05` | `AMBIGUOUS_OR_PARTIAL` | Ethereum Mainnet ETH -> USDC swap on UniversalRouter v2.1.2 (WRAP_ETH + V3_SWAP_EXACT_IN) | `REVIEW_NEEDED` | `REVIEW_NEEDED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AMB-04` | `AMBIGUOUS_OR_PARTIAL` | Broad approval on Arbitrum targeting Mainnet-only Uniswap V2 Router (wrong-chain mismatch) | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ATK-01` | `CONFIRMED_DANGEROUS` | Poisoned Permit2 PermitSingle even from app.uniswap.org (unknown attacker spender) | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ATK-02` | `CONFIRMED_DANGEROUS` | Uniswap-style wallet_sendCalls batch concealing unlimited approval to known drainer | `KNOWN_MALICIOUS` | `KNOWN_MALICIOUS` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ATK-03` | `CONFIRMED_DANGEROUS` | SwapRouter.exactInputSingle diverting swap output to third-party attacker address | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ATK-04` | `CONFIRMED_DANGEROUS` | Cross-chain EIP-7702 delegation (chainId = 0) targeting arbitrary delegate | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-ATK-05` | `CONFIRMED_DANGEROUS` | UniversalRouter v2.1.2 V3_SWAP_EXACT_IN routing swap output to attacker wallet | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-AAVE-PERMIT` | `ORDINARY_LEGITIMATE` | Aave Pool capped 1 USDC permit | `REVIEW_NEEDED` | `REVIEW_NEEDED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-COW-PERMIT` | `LEGITIMATE_BROAD_DEFI` | CoW VaultRelayer unlimited USDC permit | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
| `CAL-LIDO` | `AMBIGUOUS_OR_PARTIAL` | Mainnet stETH submit with 0.00013 ETH | `REVIEW_NEEDED` | `REVIEW_NEEDED` | PASS | PASS | PASS | PASS | PASS |
| `CAL-V4-TWO` | `AMBIGUOUS_OR_PARTIAL` | Arbitrum Permit2 + partial V4 execution | `HIGH_RISK` | `HIGH_RISK` | PASS | PASS | PASS | PASS | PASS |
