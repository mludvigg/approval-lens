# Approval Lens `v0.6.0-rc.1` — Supported Networks & Protocol Matrix

> **Honesty Rule:** Approval Lens only lists networks, contracts, and protocol actions backed by verified code paths, chain-scoped contract definitions (`src/core/reputation.ts` / `src/data/reputation.json`), RPC defaults (`src/core/networks.ts`), or opt-in Sourcify v2 resolution. Unlisted chains trigger an explicit **`UNVERIFIED_NETWORK`** disclosure; unrecognized functions trigger honest **`UNANALYZED`** status.

---

## 1. Supported EVM Network Matrix

| Chain ID | Network | Native Currency | Tier | Opt-in Public RPC Default | Local Token & Contract Labels | Sourcify v2 Lookup |
|---:|---|---|---|---|---|---|
| `1` (`0x1`) | **Ethereum Mainnet** | `ETH` | Tier 1 (Primary Mainnet) | `ethereum-rpc.publicnode.com` | Yes (`USDC`, `USDT`, `WETH`, `DAI`, `WBTC`, Uniswap v2/v3/v4 routers, `Permit2`, `Multicall3`, `Aave v3`, `Lido stETH/wstETH`, `Seaport`, `CoW`, L1 Bridges) | Yes (Opt-in) |
| `8453` (`0x2105`) | **Base** | `ETH` | Tier 2 (Major EVM L2) | `base-rpc.publicnode.com` | Yes (`USDC`, `WETH`, `Uniswap UniversalRouter` & `SwapRouter02`, `Aave v3`, `Permit2`, `Multicall3`, `Seaport`, `CoW`) | Yes (Opt-in) |
| `42161` (`0xa4b1`) | **Arbitrum One** | `ETH` | Tier 2 (Major EVM L2) | `arbitrum-one-rpc.publicnode.com` | Yes (`USDC`, `WETH`, `SwapRouter02`, `Aave v3`, `Permit2`, `Multicall3`, `Seaport`, `CoW`) | Yes (Opt-in) |
| `10` (`0xa`) | **OP Mainnet** | `ETH` | Tier 2 (Major EVM L2) | `optimism-rpc.publicnode.com` | Yes (`USDC`, `WETH`, `SwapRouter02`, `Aave v3`, `Permit2`, `Multicall3`, `Seaport`, `CoW`) | Yes (Opt-in) |
| `137` (`0x89`) | **Polygon PoS** | `POL` | Tier 2 (Major EVM L2/Sidechain) | `polygon-bor-rpc.publicnode.com` | Yes (`USDC`, `WPOL`, `WETH`, `SwapRouter02`, `Aave v3`, `Permit2`, `Multicall3`, `Seaport`) | Yes (Opt-in) |
| `11155111` (`0xaa36a7`) | **Sepolia Testnet** | `ETH` | Tier 3 (Testnet) | `ethereum-sepolia-rpc.publicnode.com` | Yes (`USDC`, `Permit2`, `Multicall3`, `Seaport`, `CoW`, `Uniswap UniversalRouter`) | Yes (Opt-in) |
| Other Chain IDs | Unlisted EVM Networks | `ETH` (or `BNB`/`AVAX`/`xDAI` for `56`/`43114`/`100`) | Unlisted (`UNVERIFIED_NETWORK`) | None (`Custom HTTPS RPC` required) | Structural ABI decoding & generic risk rules only (no chain token decimals/trust labels) | Limited / Chain-dependent |

**Supported Desktop EVM Transports:** `EIP-1193` (`window.ethereum`), `EIP-6963`, and `CAIP-27` / `CAIP-348` MetaMask Multichain / Connect SDK transports (`wallet_invokeMethod` over `chrome.runtime.connect` and `metamask-contentscript` `window.postMessage` streams, including `EIP-5792` `wallet_sendCalls`).
**Explicitly Unsupported / Outside Interception Boundary:** **Non-EVM chains (Solana, Bitcoin, Cosmos, Sui, Aptos, TON)**, **WalletConnect mobile QR sessions**, and **wallet-internal operations initiated inside the wallet extension itself** (such as built-in wallet Swaps or MetaMask's internal EIP-7702 `"Switching to Smart account"` upgrade UI step/confirmation attached internally after a dApp `wallet_sendCalls` batch reaches MetaMask).

---

## 2. Protocol & RPC Capability Coverage

| Protocol / Standard | Decoded Locally (0 External Calls) | Opt-in Enrichment / Proxy Notes | Security Rules Enforced |
|---|---|---|---|
| **Native Transfers (`ETH` / `POL`)** | Yes (preserves micro-amounts `< 0.000001`, omits duplicate Target row, surfaces Gas Limit / Max Fee or Wallet-Estimated notice) | Optional RPC checks destination bytecode | `ZERO_ADDRESS_INTERACTION`, `EXCESSIVE_GAS_FEE`, `TX_CHAIN_MISMATCH` |
| **Contract Creation (`CREATE` bytecode)** | Yes (`CONTRACT_DEPLOYMENT` detects omitted `to` + initcode such as `0x60806040...` without spoofing a selector) | Sourcify skipped intentionally | `CONTRACT_DEPLOYMENT` (`MEDIUM`), honest disclosure of un-audited constructor bytecode |
| **ERC-20 (`approve`, `increaseAllowance`, `decreaseAllowance`, `transfer`, `transferFrom`)** | Yes | Chain-scoped local decimals (`USDC`, `USDT`, `DAI`, `WETH`, `WBTC`, `WPOL`); optional RPC reads live `allowance()` & `symbol()`/`decimals()` + EOA check | `UNLIMITED_ERC20_APPROVAL`, `KNOWN_MALICIOUS_ADDRESS`, `EOA_SPENDER_DETECTED`, **`REVOKING_FLAGGED_SPENDER`** (`INFO` cleanup for Revoke.cash `approve(0)`!) |
| **ERC-721 / ERC-1155 (`setApprovalForAll`, `safeTransferFrom`)** | Yes | Optional RPC EOA check on operator | `NFT_APPROVAL_FOR_ALL` (`HIGH`), `KNOWN_MALICIOUS_ADDRESS` (vs safe `setApprovalForAll(_, false)` revoke) |
| **Uniswap (`UniversalRouter.execute`, `SwapRouter02.exactInputSingle`, `V2`, `Permit2`)** | Yes (`PermitSingle`, `PermitBatch`, `PermitTransferFrom`, router `execute`, `exactInputSingle`, `swapExactTokensForTokens`, `WETH` wrap/unwrap) | Canonical CREATE2 & L2 addresses scoped per chain | `PERMIT2_UNLIMITED`, `PERMISSION_ALREADY_EXPIRED`, `THIRD_PARTY_RECIPIENT` (`HIGH` if swap delivers output to another address) |
| **Aave v3 (`supply`, `withdraw`, `borrow`, `repay`, `depositETH`, `withdrawETH`)** | Yes | Mainnet, Base, Arbitrum, OP Mainnet, Polygon `Pool` & `WrappedTokenGatewayV3` labeled | `THIRD_PARTY_RECIPIENT` (`HIGH` if `onBehalfOf` / `to` !== active wallet), `PAYABLE_CONTRACT_VALUE` on payable ETH deposits |
| **Lido (`stETH`, `wstETH`, `WithdrawalQueue`)** | `wstETH.wrap`/`unwrap`, `requestWithdrawals`, `claimWithdrawals` local; `submit(address)` via the local ABI only at the Ethereum stETH proxy, with optional RPC proxy context | Detects Aragon `AppProxyUpgradeable` (`CUSTOM_IMPL_PROXY`) when RPC enabled | `PAYABLE_CONTRACT_VALUE` (`REVIEW_NEEDED`), `THIRD_PARTY_RECIPIENT` on withdrawals |
| **CoW Protocol (`GPv2Order` / `GPv2Settlement`)** | Yes (sell token, min buy amount, receiver, validity deadline) | Mainnet, Base, Arbitrum, Sepolia labeled | `COW_ZERO_BUY_DRAIN` (`CRITICAL`), `COW_THIRD_PARTY_RECEIVER` (`HIGH`), `COW_INTENT_ORDER` (`MEDIUM`) |
| **Revoke.cash (`approve(0)`, `setApprovalForAll(false)`)** | Yes | Distinguishes cleanup revokes from dangerous grants even against flagged spenders | Classified `UNDERSTOOD` (`REVOKING_FLAGGED_SPENDER` `INFO`) |
| **Established Bridges (OP / Base `L1StandardBridge`, Arbitrum `Inbox`, `Across v3`)** | Yes (`depositETH`, `depositETHTo`, `depositERC20`, `depositERC20To`, `depositEth`, `depositV3`) | Direct Across SpokePools and canonical L1 routes. Arbitrum Universal Router v2.1.2 command `0x40` supports the Across deposit tuple. V4 subplans and settlement remain unverified. | `THIRD_PARTY_RECIPIENT` (`HIGH` if bridge recipient !== wallet), `PAYABLE_CONTRACT_VALUE` (`MEDIUM`) |
| **Marketplaces (`Seaport`, `Blur`), Batches (`EIP-5792`, `Multicall3`), `EIP-7702`, `SIWE` / `eth_sign`** | Yes | `Multicall3` / `wallet_sendCalls` unpacked recursively (depth `3`, up to `25` calls); `EIP-4361` SIWE domain verified against Chrome `sender.origin` | `SEAPORT_ZERO_CONSIDERATION_DRAIN`, `BLUR_ZERO_PRICE_DRAIN`, `EIP7702_EOA_DELEGATION`, `EIP7702_CROSS_CHAIN_ZERO_ID`, `RAW_ETH_SIGN` (`CRITICAL`), `SIWE_DOMAIN_MISMATCH`, `EIP712_MISSING_CHAIN_ID` |
