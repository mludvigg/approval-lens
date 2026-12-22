import { ethFlow } from './ethFlow';
import { decodeFunctionData, encodeFunctionData, parseAbi, type Hex } from 'viem';
import { lookupKnownContract } from '../reputation';
import { getNativeCurrencySymbol } from '../networks';
import type { DecodedAction, GasEstimateInfo } from '../types';
import { decodeUniversalRouterCommands } from './universalRouter';

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const MAX_CALLDATA_CHARS = 256_000;
const MAX_MULTICALL_DEPTH = 3;

// >= 2^255 is treated as effectively unlimited for ERC-20 uint256 allowances
export const UNLIMITED_UINT256_THRESHOLD = 1n << 255n;

// Only the four-argument overload has an explicit amount. See QA_RODADA_3_2026-12-22.md.
const RELAY_ABI = parseAbi(['function depositErc20(address depositor,address token,uint256 amount,bytes32 id)']);

function relayDeposit(data: Hex, target: string, chainId?: number): DecodedAction | undefined {
  if (data.length !== 10 + 64 * 4 || (chainId !== 1 && chainId !== 42161) ||
      lookupKnownContract(target, chainId)?.role !== 'relay_depository') return;
  try {
    const { args } = decodeFunctionData({abi: RELAY_ABI, data});
    const [depositor, token, amount] = args;
    if (token === ZERO_ADDRESS || encodeFunctionData({abi: RELAY_ABI, functionName:'depositErc20', args}) !== data.toLowerCase()) return;
    // The opaque id contains no locally verifiable destination. Do not export it.
    return {
      kind:'PROTOCOL_CALL', protocolName:'Relay', functionName:'RelayDepository.depositErc20',
      selector:'0xe8017952', targetContract:target, tokenAddress:token, amountRaw:String(amount),
      depositor, abiSource:'local', isPartialDecode:true,
      summary:'Relay ERC-20 deposit request on the source network. Destination and delivery unverified.',
    };
  } catch { return; }
}

const KNOWN_ABI = parseAbi([
  // ERC-20
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function decreaseAllowance(address spender, uint256 subtractedValue)',
  'function transfer(address to, uint256 amount)',
  'function transferFrom(address from, address to, uint256 amount)',
  // ERC-721 / ERC-1155
  'function setApprovalForAll(address operator, bool approved)',
  'function safeTransferFrom(address from, address to, uint256 tokenId)',
  'function safeTransferFrom(address from, address to, uint256 id, uint256 value, bytes data)',
  // Permit2 on-chain approve
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  // Multicall variants (OpenZeppelin / Uniswap V3 / SwapRouter02)
  'function multicall(bytes[] data)',
  'function multicall(uint256 deadline, bytes[] data)',
  'function multicall(bytes32 previousBlockhash, bytes[] data)',
  // Multicall3 cross-contract batching (0xcA11bde05977b3631167028862bE2a173976CA11)
  'function aggregate((address target, bytes callData)[] calls)',
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls)',
  'function aggregate3Value((address target, bool allowFailure, uint256 value, bytes callData)[] calls)',
  'function tryAggregate(bool requireSuccess, (address target, bytes callData)[] calls)',
  // WETH wrap / unwrap
  'function deposit()',
  'function withdraw(uint256 wad)',
  // Lido stETH (canonical Mainnet staking), wstETH & WithdrawalQueue
  'function submit(address _referral)',
  'function wrap(uint256 _stETHAmount)',
  'function unwrap(uint256 _wstETHAmount)',
  'function requestWithdrawals(uint256[] _amounts, address _owner)',
  'function claimWithdrawals(uint256[] _requestIds, uint256[] _hints)',
  // Aave v3 Pool & WrappedTokenGatewayV3
  'function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)',
  'function withdraw(address asset, uint256 amount, address to)',
  'function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf)',
  'function repay(address asset, uint256 amount, uint256 interestRateMode, address onBehalfOf)',
  'function depositETH(address pool, address onBehalfOf, uint16 referralCode)',
  'function withdrawETH(address pool, uint256 amount, address to)',
  // Uniswap UniversalRouter & SwapRouter02 / V3 / V2
  'function execute(bytes commands, bytes[] inputs, uint256 deadline)',
  'function execute(bytes commands, bytes[] inputs)',
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)',
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)',
  'function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)',
  // Canonical L1 Bridges (OP Mainnet / Base StandardBridge, Arbitrum Inbox) & Across SpokePool v3
  'function depositETH(uint32 _minGasLimit, bytes _extraData)',
  'function depositETHTo(address _to, uint32 _minGasLimit, bytes _extraData)',
  'function depositERC20(address _l1Token, address _l2Token, uint256 _amount, uint32 _minGasLimit, bytes _extraData)',
  'function depositERC20To(address _l1Token, address _l2Token, address _to, uint256 _amount, uint32 _minGasLimit, bytes _extraData)',
  'function depositEth()',
  'function depositV3(address depositor, address recipient, address inputToken, address outputToken, uint256 inputAmount, uint256 outputAmount, uint256 destinationChainId, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message)',
]);

export const UNLIMITED_UINT160_THRESHOLD = 1n << 159n;

// Registry 2026.12.18-mainnet-v4. docs.lido.fi/deployed-contracts/ and /contracts/lido/#submit
const CANONICAL_LIDO_STETH_MAINNET = '0xae7ab96520de3a18e5e111b5eaab095312d7fe84';

const CANONICAL_L1_BRIDGE_DESTINATIONS: Record<string, { protocol: string; destinationChainId: number }> = {
  '0x99c9fc46f92e8a1c0dec1b1747d010903e884be1': {
    protocol: 'OP Mainnet Standard Bridge',
    destinationChainId: 10,
  },
  '0x3154cf16ccdb4c6d922629664174b904d80f2c35': {
    protocol: 'Base L1StandardBridge',
    destinationChainId: 8453,
  },
};

const CANONICAL_ACROSS_SPOKEPOOLS: Record<number, string> = {
  1: '0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5',
  10: '0x6f26bf09b1c792e3228e5467807a900a503c0281',
  137: '0x9295ee1d8c5b022be115a2ad3c30c72e34e7f096',
  8453: '0x09aea4b2242abc8bb4bb78d537a67a245a7bec64',
  42161: '0xe35e9842fceaca96570b734083f4a58e8f7c5f2a',
};

export function isHexString(value: unknown): value is Hex {
  return typeof value === 'string' && /^0x[0-9a-fA-F]*$/.test(value);
}

export function shortAddr(addr?: string): string {
  if (!addr || addr.length < 12) return addr || 'unknown';
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

export function isUnlimitedAmount(amount: bigint, bits: 256 | 160 = 256): boolean {
  return bits === 160
    ? amount >= UNLIMITED_UINT160_THRESHOLD
    : amount >= UNLIMITED_UINT256_THRESHOLD;
}

export interface Eip7702AuthItem {
  address?: string;
  contractAddress?: string;
  chainId?: string | number;
  nonce?: string | number;
}

export interface TxLike {
  to?: string | null;
  from?: string;
  data?: string;
  input?: string;
  value?: string | number;
  chainId?: string | number;
  gas?: string | number;
  gasLimit?: string | number;
  maxFeePerGas?: string | number;
  maxPriorityFeePerGas?: string | number;
  gasPrice?: string | number;
  type?: string | number;
  authorizationList?: Eip7702AuthItem[];
  authorizations?: Eip7702AuthItem[];
}

export function extractExplicitTxChainId(tx?: TxLike): number | undefined {
  if (!tx || tx.chainId === undefined) return undefined;
  return parseNumericChainId(tx.chainId);
}

export function extractTxGasEstimate(tx: TxLike, chainId?: number): GasEstimateInfo {
  const nativeSymbol = getNativeCurrencySymbol(chainId);
  const gasLimitVal = parseBigIntQuantity(tx.gas ?? tx.gasLimit);
  const maxFeeVal = parseBigIntQuantity(tx.maxFeePerGas);
  const priorityFeeVal = parseBigIntQuantity(tx.maxPriorityFeePerGas);
  const gasPriceVal = parseBigIntQuantity(tx.gasPrice);

  const effectiveRate =
    maxFeeVal !== null ? maxFeeVal : gasPriceVal !== null ? gasPriceVal : null;
  const maxPossibleFee =
    gasLimitVal !== null && effectiveRate !== null ? gasLimitVal * effectiveRate : null;

  const hasAny =
    gasLimitVal !== null ||
    maxFeeVal !== null ||
    priorityFeeVal !== null ||
    gasPriceVal !== null;

  return {
    status: hasAny ? 'dapp_supplied' : 'wallet_estimated',
    gasLimit: gasLimitVal !== null ? gasLimitVal.toString() : undefined,
    maxFeePerGasWei: maxFeeVal !== null ? maxFeeVal.toString() : undefined,
    maxPriorityFeePerGasWei: priorityFeeVal !== null ? priorityFeeVal.toString() : undefined,
    gasPriceWei: gasPriceVal !== null ? gasPriceVal.toString() : undefined,
    maxPossibleFeeWei: maxPossibleFee !== null ? maxPossibleFee.toString() : undefined,
    nativeSymbol,
  };
}

export interface WalletSendCallsPayload {
  version?: string;
  chainId?: string;
  from?: string;
  calls?: TxLike[];
  authorizationList?: Eip7702AuthItem[];
  capabilities?: Record<string, unknown>;
}

function parseNumericChainId(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
    return Math.floor(raw);
  }
  if (typeof raw === 'string') {
    const t = raw.trim();
    if (!t || t === '0x' || t === '0x0' || t === '0') return 0;
    const parsed = t.startsWith('0x') || t.startsWith('0X')
      ? Number.parseInt(t, 16)
      : Number.parseInt(t, 10);
    if (Number.isFinite(parsed) && parsed >= 0) return parsed;
  }
  return undefined;
}

function isEip7702TxType(txType: unknown): boolean {
  if (txType === 4) return true;
  if (typeof txType === 'string') {
    const norm = txType.trim().toLowerCase();
    return norm === '0x4' || norm === '0x04' || norm === '4';
  }
  return false;
}

function extractEip7702Details(source: {
  type?: unknown;
  authorizationList?: unknown;
  authorizations?: unknown;
  capabilities?: Record<string, unknown>;
}): { is7702: boolean; delegates: string[]; chainIds: number[]; hasCrossChainWildcard: boolean; count: number } {
  const listA = Array.isArray(source.authorizationList) ? source.authorizationList : [];
  const listB = Array.isArray(source.authorizations) ? source.authorizations : [];
  const capAuth =
    source.capabilities && Array.isArray(source.capabilities.authorizationList)
      ? source.capabilities.authorizationList
      : [];
  const combined = [...listA, ...listB, ...capAuth] as Eip7702AuthItem[];
  const explicitType4 = isEip7702TxType(source.type);

  if (!explicitType4 && combined.length === 0) {
    return { is7702: false, delegates: [], chainIds: [], hasCrossChainWildcard: false, count: 0 };
  }

  const delegates: string[] = [];
  const chainIds: number[] = [];
  let hasCrossChainWildcard = false;

  for (const item of combined) {
    if (!item || typeof item !== 'object') continue;
    const addr =
      typeof item.address === 'string' && item.address.trim()
        ? item.address.trim()
        : typeof item.contractAddress === 'string' && item.contractAddress.trim()
          ? item.contractAddress.trim()
          : undefined;
    if (addr && !delegates.some((d) => d.toLowerCase() === addr.toLowerCase())) {
      delegates.push(addr);
    }
    const cid = parseNumericChainId(item.chainId);
    if (cid !== undefined) {
      if (!chainIds.includes(cid)) chainIds.push(cid);
      if (cid === 0) hasCrossChainWildcard = true;
    }
  }

  return {
    is7702: true,
    delegates,
    chainIds,
    hasCrossChainWildcard,
    count: Math.max(combined.length, explicitType4 ? 1 : 0),
  };
}

export function decodeDirectAuthorization(params: unknown[]): DecodedAction {
  const first = (params[0] ?? {}) as Eip7702AuthItem & { authorizationList?: Eip7702AuthItem[] };
  const asList = Array.isArray(params[0])
    ? (params[0] as Eip7702AuthItem[])
    : Array.isArray(first.authorizationList)
      ? first.authorizationList
      : [first];
  const info = extractEip7702Details({ type: 4, authorizationList: asList });
  const primaryDelegate = info.delegates[0];
  return {
    kind: 'EIP7702_AUTHORIZATION',
    functionName: 'EIP-7702 Set EOA Code',
    targetContract: primaryDelegate,
    spender: primaryDelegate,
    eip7702Details: {
      authorizationCount: info.count,
      delegates: info.delegates,
      chainIds: info.chainIds,
      hasCrossChainWildcard: info.hasCrossChainWildcard,
    },
    summary: primaryDelegate
      ? `Delegate EOA wallet smart-contract code execution (EIP-7702) to ${shortAddr(primaryDelegate)}`
      : 'Delegate EOA wallet smart-contract code execution (EIP-7702)',
  };
}

export function decodeWalletSendCalls(
  params: unknown[],
  fallbackChainId?: number,
): {
  decoded: DecodedAction;
  batchChainIdHex?: string;
} {
  const payload = (params[0] ?? {}) as WalletSendCallsPayload;
  const calls = Array.isArray(payload.calls) ? payload.calls : [];
  const owner = typeof payload.from === 'string' ? payload.from : undefined;
  const batchChainIdHex =
    typeof payload.chainId === 'string' ? payload.chainId : undefined;
  const batchChainIdNum =
    batchChainIdHex && /^0x[0-9a-f]+$/i.test(batchChainIdHex)
      ? Number.parseInt(batchChainIdHex, 16)
      : undefined;
  const effectiveChainId =
    batchChainIdNum !== undefined && Number.isFinite(batchChainIdNum) && batchChainIdNum > 0
      ? batchChainIdNum
      : fallbackChainId;

  const batchAuth = extractEip7702Details(payload);
  if (calls.length === 0 && !batchAuth.is7702) {
    return {
      batchChainIdHex,
      decoded: {
        kind: 'UNKNOWN_CALLDATA',
        functionName: 'wallet_sendCalls',
        owner,
        summary: 'Empty or malformed EIP-5792 wallet_sendCalls batch',
      },
    };
  }

  const subActions = calls.slice(0, 25).map((call) =>
    decodeTransaction(
      {
        ...call,
        from: call.from ?? owner,
      },
      effectiveChainId,
      (payload.chainId === undefined || batchChainIdNum === effectiveChainId) &&
        (fallbackChainId === undefined || fallbackChainId === effectiveChainId),
    ),
  );
  if (batchAuth.is7702) {
    subActions.unshift(
      decodeDirectAuthorization([
        {
          authorizationList: [
            ...(payload.authorizationList ?? []),
            ...((Array.isArray(payload.capabilities?.authorizationList)
              ? payload.capabilities.authorizationList
              : []) as Eip7702AuthItem[]),
          ],
        },
      ]),
    );
  }

  const primarySubTarget =
    subActions.find((s) => s.kind !== 'NATIVE_TRANSFER' && s.targetContract)?.targetContract ??
    subActions[0]?.targetContract;

  return {
    batchChainIdHex,
    decoded: {
      kind: 'MULTICALL',
      functionName: 'EIP-5792 wallet_sendCalls',
      itemCount: calls.length,
      owner,
      targetContract: primarySubTarget,
      subActions,
      summary: `EIP-5792 wallet_sendCalls batch containing ${calls.length} transaction(s)`,
    },
  };
}

export function decodeTransaction(tx: TxLike, chainId?: number, consistentNetwork = true): DecodedAction {
  const data = tx.data ?? tx.input ?? '0x';
  const target =
    typeof tx.to === 'string' && tx.to.trim().length > 0 ? tx.to.trim() : undefined;
  const valBigInt = parseHexBigInt(tx.value);
  const owner = typeof tx.from === 'string' ? tx.from : undefined;
  const authInfo = extractEip7702Details(tx);
  const nativeSym = getNativeCurrencySymbol(chainId);

  if (authInfo.is7702) {
    const primaryDelegate = authInfo.delegates[0];
    const hasInnerCalldata = Boolean(data && data !== '0x' && data !== '0x0');
    const innerActions = hasInnerCalldata
      ? [decodeCalldata(data, target, 0, owner, chainId)]
      : undefined;
    return {
      kind: 'EIP7702_AUTHORIZATION',
      functionName: 'EIP-7702 type-0x04 EOA Delegation',
      targetContract: primaryDelegate ?? target,
      spender: primaryDelegate,
      recipient: valBigInt > 0n ? target : undefined,
      owner,
      ...(valBigInt > 0n ? { nativeValueRaw: valBigInt.toString() } : {}),
      ...(innerActions ? { subActions: innerActions } : {}),
      eip7702Details: {
        authorizationCount: authInfo.count,
        delegates: authInfo.delegates,
        chainIds: authInfo.chainIds,
        hasCrossChainWildcard: authInfo.hasCrossChainWildcard,
      },
      summary: primaryDelegate
        ? `Delegate EOA wallet smart-contract code execution (EIP-7702) to ${shortAddr(primaryDelegate)}`
        : 'Delegate EOA wallet smart-contract code execution (EIP-7702)',
    };
  }

  // Distinguish contract creation (`tx.to` omitted / empty + initcode) from ordinary contract calls
  const hasCalldata = Boolean(data && data !== '0x' && data !== '0x0');
  if (!target && hasCalldata && isHexString(data)) {
    const bytecodeBytes = Math.floor(Math.max(0, data.length - 2) / 2);
    return {
      kind: 'CONTRACT_DEPLOYMENT',
      functionName: 'Contract Creation (CREATE)',
      owner,
      bytecodeBytes,
      amountRaw: valBigInt.toString(),
      ...(valBigInt > 0n ? { nativeValueRaw: valBigInt.toString() } : {}),
      rawPreview: data.length > 74 ? `${data.slice(0, 74)}…` : data,
      summary:
        valBigInt > 0n
          ? `Deploy new smart contract (${bytecodeBytes} bytes initcode) with ${valBigInt.toString()} wei`
          : `Deploy new smart contract (${bytecodeBytes} bytes initcode)`,
    };
  }

  if (!hasCalldata) {
    return {
      kind: 'NATIVE_TRANSFER',
      targetContract: target,
      recipient: target,
      owner,
      amountRaw: valBigInt.toString(),
      summary: target
        ? `Send native ${nativeSym} (${valBigInt.toString()} wei) to ${shortAddr(target)}`
        : 'Malformed transaction (no recipient or initcode)',
    };
  }

  // Restrict attribution to direct, nonpayable calls with consistent chain evidence.
  const deposit = consistentNetwork && target && isHexString(data) && data.slice(0,10).toLowerCase()==='0xe8017952' &&
    (tx.chainId === undefined || (/^(0x[0-9a-f]+|[0-9]+)$/i.test(String(tx.chainId)) && Number(tx.chainId) === chainId)) &&
    (tx.value === undefined || /^(0x)?0+$/i.test(String(tx.value))) &&
    (tx.input === undefined || tx.input === data)
    ? relayDeposit(data, target, chainId) : undefined;
  const decoded = deposit ?? decodeCalldata(data, target, 0, owner, chainId);
  if (valBigInt > 0n || owner) {
    return {
      ...decoded,
      owner: decoded.owner ?? owner,
      ...(valBigInt > 0n ? { nativeValueRaw: valBigInt.toString() } : {}),
    };
  }
  return decoded;
}

export function decodeCalldata(
  rawData: string,
  targetContract?: string,
  depth = 0,
  txOwner?: string,
  chainId?: number,
): DecodedAction {
  if (!isHexString(rawData) || rawData.length < 10) {
    return {
      kind: 'UNKNOWN_CALLDATA',
      targetContract,
      summary: 'Malformed or truncated calldata (cannot be decoded)',
    };
  }

  if (rawData.length > MAX_CALLDATA_CHARS) {
    return {
      kind: 'UNKNOWN_CALLDATA',
      targetContract,
      selector: rawData.slice(0, 10),
      summary: `Oversized calldata (${Math.floor((rawData.length - 2) / 2)} bytes) exceeded safe decoding limit`,
    };
  }

  const selector = rawData.slice(0, 10).toLowerCase();

  try {
    if (selector === '0x322bba21') {
      const order = ethFlow(rawData, targetContract, chainId, txOwner);
      if (order) return order;
    }
    const decoded = decodeFunctionData({
      abi: KNOWN_ABI,
      data: rawData,
    });

    const args = decoded.args ?? [];

    switch (decoded.functionName) {
      case 'approve': {
        // Distinguish ERC-20 approve(address,uint256) vs Permit2 approve(address,address,uint160,uint48)
        if (args.length === 2) {
          const spender = String(args[0]);
          const amount = BigInt(args[1] as bigint);
          const unlimited = isUnlimitedAmount(amount, 256);
          return {
            kind: 'ERC20_APPROVE',
            functionName: 'approve(address,uint256)',
            selector,
            targetContract,
            tokenAddress: targetContract,
            spender,
            amountRaw: amount.toString(),
            isUnlimited: unlimited,
            allowanceScope: 'persistent_erc20',
            summary:
              amount === 0n
                ? `Revoke ERC-20 allowance for ${shortAddr(spender)}`
                : unlimited
                  ? `Grant UNLIMITED ERC-20 spending approval to ${shortAddr(spender)}`
                  : `Approve ${shortAddr(spender)} to spend ${amount.toString()} raw token units`,
          };
        }
        if (args.length === 4) {
          const token = String(args[0]);
          const spender = String(args[1]);
          const amount = BigInt(args[2] as bigint);
          const expiration = BigInt(args[3] as number | bigint);
          const unlimited = isUnlimitedAmount(amount, 160);
          return {
            kind: 'ERC20_APPROVE',
            functionName: 'approve(address,address,uint160,uint48)',
            selector,
            targetContract,
            tokenAddress: token,
            spender,
            amountRaw: amount.toString(),
            deadline: expiration.toString(),
            isUnlimited: unlimited,
            allowanceScope: 'time_bounded_permit2',
            summary: unlimited
              ? `Grant UNLIMITED Permit2 on-chain approval for ${shortAddr(token)} to ${shortAddr(spender)}`
              : `Approve Permit2 on-chain allowance (${amount.toString()} raw units) for ${shortAddr(token)} to ${shortAddr(spender)}`,
          };
        }
        break;
      }

      case 'increaseAllowance': {
        const spender = String(args[0]);
        const amount = BigInt(args[1] as bigint);
        const unlimited = isUnlimitedAmount(amount, 256);
        return {
          kind: 'ERC20_INCREASE_ALLOWANCE',
          functionName: 'increaseAllowance(address,uint256)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          spender,
          amountRaw: amount.toString(),
          isUnlimited: unlimited,
          allowanceScope: 'persistent_erc20',
          summary: unlimited
            ? `Increase ERC-20 allowance by an UNLIMITED amount for ${shortAddr(spender)}`
            : `Increase ERC-20 allowance for ${shortAddr(spender)} by ${amount.toString()} raw units`,
        };
      }

      case 'decreaseAllowance': {
        const spender = String(args[0]);
        const amount = BigInt(args[1] as bigint);
        return {
          kind: 'ERC20_DECREASE_ALLOWANCE',
          functionName: 'decreaseAllowance(address,uint256)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          spender,
          amountRaw: amount.toString(),
          isUnlimited: false,
          summary: `Decrease ERC-20 allowance for ${shortAddr(spender)} by ${amount.toString()} raw units`,
        };
      }

      case 'transfer': {
        const recipient = String(args[0]);
        const amount = BigInt(args[1] as bigint);
        return {
          kind: 'ERC20_TRANSFER',
          functionName: 'transfer(address,uint256)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          recipient,
          amountRaw: amount.toString(),
          summary: `Transfer ${amount.toString()} raw token units to ${shortAddr(recipient)}`,
        };
      }

      case 'transferFrom': {
        const owner = String(args[0]);
        const recipient = String(args[1]);
        const amount = BigInt(args[2] as bigint);
        return {
          kind: 'ERC20_TRANSFER_FROM',
          functionName: 'transferFrom(address,address,uint256)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          owner,
          recipient,
          amountRaw: amount.toString(),
          summary: `Transfer ${amount.toString()} raw units from ${shortAddr(owner)} to ${shortAddr(recipient)}`,
        };
      }

      case 'setApprovalForAll': {
        const operator = String(args[0]);
        const approved = Boolean(args[1]);
        return {
          kind: 'NFT_SET_APPROVAL_FOR_ALL',
          functionName: 'setApprovalForAll(address,bool)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          spender: operator,
          approved,
          isUnlimited: approved,
          summary: approved
            ? `Grant FULL collection transfer rights (setApprovalForAll) to ${shortAddr(operator)}`
            : `Revoke collection transfer rights from ${shortAddr(operator)}`,
        };
      }

      case 'safeTransferFrom': {
        const owner = String(args[0]);
        const recipient = String(args[1]);
        const tokenId = BigInt(args[2] as bigint);
        return {
          kind: 'NFT_TRANSFER',
          functionName:
            args.length === 5
              ? 'safeTransferFrom(address,address,uint256,uint256,bytes)'
              : 'safeTransferFrom(address,address,uint256)',
          selector,
          targetContract,
          tokenAddress: targetContract,
          owner,
          recipient,
          amountRaw: tokenId.toString(),
          summary: `Transfer NFT #${tokenId.toString()} from ${shortAddr(owner)} to ${shortAddr(recipient)}`,
        };
      }

      case 'multicall': {
        const callsArg = (args.length === 2 ? args[1] : args[0]) as readonly string[];
        if (depth >= MAX_MULTICALL_DEPTH) {
          return {
            kind: 'UNKNOWN_CALLDATA',
            functionName: 'multicall',
            selector,
            targetContract,
            summary: `Nested multicall exceeded max depth (${MAX_MULTICALL_DEPTH}); remaining calls unanalyzed`,
          };
        }
        const subActions = callsArg
          .slice(0, 25)
          .map((subCall) => decodeCalldata(subCall, targetContract, depth + 1, txOwner, chainId));

        return {
          kind: 'MULTICALL',
          functionName:
            args.length === 2 ? 'multicall(deadline/hash,bytes[])' : 'multicall(bytes[])',
          selector,
          targetContract,
          subActions,
          summary: `Batched multicall containing ${callsArg.length} inner call(s)`,
        };
      }

      case 'aggregate':
      case 'aggregate3':
      case 'aggregate3Value':
      case 'tryAggregate': {
        if (depth >= MAX_MULTICALL_DEPTH) {
          return {
            kind: 'UNKNOWN_CALLDATA',
            functionName: `Multicall3.${decoded.functionName}`,
            selector,
            targetContract,
            summary: `Nested Multicall3 exceeded max depth (${MAX_MULTICALL_DEPTH}); remaining calls unanalyzed`,
          };
        }

        const rawTuples = (
          decoded.functionName === 'tryAggregate' ? args[1] : args[0]
        ) as ReadonlyArray<{
          target?: string;
          callData?: string;
          value?: bigint | number;
        }>;

        const subActions: DecodedAction[] = rawTuples.slice(0, 25).map((item) => {
          const subTarget = typeof item?.target === 'string' ? item.target : targetContract;
          const subData = typeof item?.callData === 'string' ? item.callData : '0x';
          const subValue =
            item?.value !== undefined ? BigInt(item.value as bigint | number) : 0n;

          if ((!subData || subData === '0x' || subData === '0x0') && subValue > 0n) {
            return {
              kind: 'NATIVE_TRANSFER',
              targetContract: subTarget,
              recipient: subTarget,
              amountRaw: subValue.toString(),
              summary: `Send native currency (${subValue.toString()} wei) to ${shortAddr(subTarget)}`,
            };
          }
          const subDecoded = decodeCalldata(subData, subTarget, depth + 1, txOwner, chainId);
          return subValue > 0n
            ? { ...subDecoded, nativeValueRaw: subValue.toString() }
            : subDecoded;
        });

        return {
          kind: 'MULTICALL',
          functionName: `Multicall3.${decoded.functionName}`,
          selector,
          targetContract,
          subActions,
          summary: `Multicall3 batch (${decoded.functionName}) containing ${rawTuples.length} cross-contract call(s)`,
        };
      }

      // WETH wrap / unwrap
      case 'deposit': {
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'WETH',
          functionName: 'deposit()',
          selector,
          targetContract,
          tokenAddress: targetContract,
          owner: txOwner,
          summary: `Wrap native ETH into WETH (${shortAddr(targetContract)})`,
        };
      }
      case 'withdraw': {
        if (args.length === 1) {
          const wad = BigInt(args[0] as bigint);
          return {
            kind: 'PROTOCOL_CALL',
            protocolName: 'WETH',
            functionName: 'withdraw(uint256)',
            selector,
            targetContract,
            tokenAddress: targetContract,
            owner: txOwner,
            amountRaw: wad.toString(),
            summary: `Unwrap ${wad.toString()} raw units of WETH back into native ETH`,
          };
        }
        if (args.length === 3) {
          const asset = String(args[0]);
          const amt = BigInt(args[1] as bigint);
          const recipient = String(args[2]);
          return {
            kind: 'PROTOCOL_CALL',
            protocolName: 'Aave v3',
            functionName: 'Aave.withdraw(address,uint256,address)',
            selector,
            targetContract,
            tokenAddress: asset,
            owner: txOwner,
            recipient,
            amountRaw: amt.toString(),
            summary: `Withdraw ${amt.toString()} raw units of ${shortAddr(asset)} from Aave v3 to ${shortAddr(recipient)}`,
          };
        }
        break;
      }

      // Lido canonical Ethereum Mainnet staking + wstETH / Withdrawal Queue
      case 'submit': {
        // Strict chain + contract provenance gate: never classify arbitrary `submit(address)` calls as Lido staking
        if (
          chainId !== 1 ||
          rawData.length !== 74 ||
          !targetContract ||
          targetContract.toLowerCase() !== CANONICAL_LIDO_STETH_MAINNET
        ) {
          break;
        }
        const referral = String(args[0]);
        const referralLabel =
          referral.toLowerCase() === ZERO_ADDRESS ? 'none (0x0000…0000)' : shortAddr(referral);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Lido',
          functionName: 'stETH.submit(address)',
          selector,
          targetContract,
          owner: txOwner,
          abiSource: 'local',
          inputIsNative: true,
          isPartialDecode: true,
          decodedArgs: [{ name: '_referral', type: 'address', value: referral }],
          summary: `Stake native ETH in Lido stETH (referral: ${referralLabel}; stETH output depends on pool state and is not simulated)`,
        };
      }
      case 'wrap': {
        const amt = BigInt(args[0] as bigint);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Lido',
          functionName: 'wstETH.wrap(uint256)',
          selector,
          targetContract,
          owner: txOwner,
          amountRaw: amt.toString(),
          summary: `Wrap ${amt.toString()} raw units into wstETH`,
        };
      }
      case 'unwrap': {
        const amt = BigInt(args[0] as bigint);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Lido',
          functionName: 'wstETH.unwrap(uint256)',
          selector,
          targetContract,
          owner: txOwner,
          amountRaw: amt.toString(),
          summary: `Unwrap ${amt.toString()} raw units of wstETH to stETH`,
        };
      }
      case 'requestWithdrawals': {
        const rec = String(args[1]);
        const amounts = (args[0] as readonly bigint[]) ?? [];
        const total = amounts.reduce((a, b) => a + BigInt(b), 0n);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Lido',
          functionName: 'Lido.requestWithdrawals(uint256[],address)',
          selector,
          targetContract,
          owner: txOwner,
          recipient: rec,
          amountRaw: total.toString(),
          summary: `Request Lido withdrawal of ${total.toString()} raw units for ${shortAddr(rec)}`,
        };
      }
      case 'claimWithdrawals': {
        const ids = (args[0] as readonly bigint[]) ?? [];
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Lido',
          functionName: 'Lido.claimWithdrawals(uint256[],uint256[])',
          selector,
          targetContract,
          owner: txOwner,
          summary: `Claim ${ids.length} finalized Lido withdrawal NFT(s)`,
        };
      }

      // Aave v3 Lending Pool & ETH Gateway
      case 'supply': {
        const asset = String(args[0]);
        const amt = BigInt(args[1] as bigint);
        const onBehalfOf = String(args[2]);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Aave v3',
          functionName: 'Aave.supply(address,uint256,address,uint16)',
          selector,
          targetContract,
          tokenAddress: asset,
          owner: txOwner,
          recipient: onBehalfOf,
          amountRaw: amt.toString(),
          summary: `Supply ${amt.toString()} raw units of ${shortAddr(asset)} to Aave v3 for ${shortAddr(onBehalfOf)}`,
        };
      }
      case 'borrow': {
        const asset = String(args[0]);
        const amt = BigInt(args[1] as bigint);
        const onBehalfOf = String(args[4]);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Aave v3',
          functionName: 'Aave.borrow(address,uint256,uint256,uint16,address)',
          selector,
          targetContract,
          tokenAddress: asset,
          owner: txOwner,
          recipient: onBehalfOf,
          amountRaw: amt.toString(),
          summary: `Borrow ${amt.toString()} raw units of ${shortAddr(asset)} on Aave v3 (on behalf of ${shortAddr(onBehalfOf)})`,
        };
      }
      case 'repay': {
        const asset = String(args[0]);
        const amt = BigInt(args[1] as bigint);
        const onBehalfOf = String(args[3]);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Aave v3',
          functionName: 'Aave.repay(address,uint256,uint256,address)',
          selector,
          targetContract,
          tokenAddress: asset,
          owner: txOwner,
          recipient: onBehalfOf,
          amountRaw: amt.toString(),
          summary: `Repay Aave v3 debt (${amt.toString()} raw units of ${shortAddr(asset)}) for ${shortAddr(onBehalfOf)}`,
        };
      }
      case 'depositETH': {
        if (args.length === 3) {
          const onBehalfOf = String(args[1]);
          return {
            kind: 'PROTOCOL_CALL',
            protocolName: 'Aave v3',
            functionName: 'Aave.depositETH(address,address,uint16)',
            selector,
            targetContract,
            owner: txOwner,
            recipient: onBehalfOf,
            summary: `Deposit native ETH into Aave v3 for ${shortAddr(onBehalfOf)}`,
          };
        }
        const l1Match =
          chainId === 1 && targetContract
            ? CANONICAL_L1_BRIDGE_DESTINATIONS[targetContract.toLowerCase()]
            : undefined;
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: l1Match?.protocol ?? 'Bridge contract',
          functionName: 'Bridge.depositETH(uint32,bytes)',
          selector,
          targetContract,
          owner: txOwner,
          recipient: txOwner,
          inputIsNative: true,
          isPartialDecode: !l1Match,
          bridgeDetails: {
            bridgeProtocol: l1Match?.protocol ?? 'Unverified bridge contract',
            sourceChainId: chainId,
            destinationChainId: l1Match?.destinationChainId,
            destinationKnown: Boolean(l1Match),
          },
          summary: l1Match
            ? `Initiate ETH bridge deposit via ${l1Match.protocol} to chain ${l1Match.destinationChainId} (completion not simulated)`
            : `Bridge depositETH call to ${shortAddr(targetContract)} (destination chain unverified)`,
        };
      }
      case 'withdrawETH': {
        const amt = BigInt(args[1] as bigint);
        const recipient = String(args[2]);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Aave v3',
          functionName: 'Aave.withdrawETH(address,uint256,address)',
          selector,
          targetContract,
          owner: txOwner,
          recipient,
          amountRaw: amt.toString(),
          summary: `Withdraw native ETH (${amt.toString()} wei) from Aave v3 to ${shortAddr(recipient)}`,
        };
      }

      // Uniswap UniversalRouter / SwapRouter
      case 'execute': {
        const commandsHex = typeof args[0] === 'string' ? args[0] : '0x';
        const inputs = (args[1] as readonly string[]) ?? [];
        const deadline = args.length === 3 ? String(args[2]) : undefined;
        const deployment = chainId === undefined ? null : lookupKnownContract(targetContract, chainId);
        const recognized = deployment?.role === 'dex_router' && deployment.name.startsWith('Uniswap Universal Router');
        const cmdDetails = decodeUniversalRouterCommands({
          commandsHex,
          inputs,
          routerAddress: targetContract,
          chainId,
          txOwner,
        });
        const canonical = encodeFunctionData({abi:KNOWN_ABI,functionName:'execute',
          args:deadline===undefined?[commandsHex as Hex,inputs as Hex[]]:[commandsHex as Hex,inputs as Hex[],BigInt(deadline)]});
        const exactEncoding = canonical === rawData.toLowerCase();
        if (!recognized || !exactEncoding) {
          cmdDetails.primaryRecipient = cmdDetails.primaryTokenOut = cmdDetails.primaryMinOutputRaw = undefined;
          cmdDetails.primaryMinOutputIsNative = false;
        }
        // Retain nested warnings even when execution at this address cannot be attributed to Uniswap.
        if (!recognized) cmdDetails.unsupportedCommands.push('execute(bytes,bytes[])');
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: recognized ? 'Uniswap Universal Router' : undefined,
          functionName:
            args.length === 3
              ? 'UniversalRouter.execute(bytes,bytes[],uint256)'
              : 'UniversalRouter.execute(bytes,bytes[])',
          selector,
          targetContract,
          tokenAddress: cmdDetails.primaryTokenIn,
          outputTokenAddress: cmdDetails.primaryTokenOut,
          amountRaw: cmdDetails.primaryAmountInRaw,
          minOutputRaw: cmdDetails.primaryMinOutputRaw,
          outerEncoding: exactEncoding?'canonical':'non_canonical',
          trailingBytes: !exactEncoding && rawData.toLowerCase().startsWith(canonical)
            ? (rawData.length-canonical.length)/2 : undefined,
          minOutputIsNative: cmdDetails.primaryMinOutputIsNative || (cmdDetails.primaryTokenOut ? false : undefined),
          inputIsNative: cmdDetails.primaryInputIsNative || (cmdDetails.primaryTokenIn ? false : undefined),
          owner: txOwner,
          recipient: cmdDetails.primaryRecipient,
          deadline,
          isPartialDecode: cmdDetails.isPartialDecode,
          commandCount: cmdDetails.commandCount,
          inputCount: inputs.length,
          unsupportedCommands:
            cmdDetails.unsupportedCommands.length > 0
              ? cmdDetails.unsupportedCommands
              : undefined,
          subActions: cmdDetails.subActions.length > 0 ? cmdDetails.subActions : undefined,
          summary: `${recognized ? 'Uniswap Universal Router' : 'Unverified router'} execution (${cmdDetails.commandCount} command(s), ${inputs.length} input(s))`,
        };
      }
      case 'exactInputSingle': {
        const p = args[0] as Record<string, unknown>;
        const tokenIn = String(p.tokenIn ?? '');
        const recipient = typeof p.recipient === 'string' ? p.recipient : undefined;
        const amountIn = BigInt((p.amountIn as bigint) ?? 0n);
        const deadline = p.deadline !== undefined ? String(p.deadline) : undefined;
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Uniswap SwapRouter',
          functionName: 'SwapRouter.exactInputSingle',
          selector,
          targetContract,
          tokenAddress: tokenIn,
          owner: txOwner,
          recipient,
          deadline,
          amountRaw: amountIn.toString(),
          summary: `Uniswap swap (${amountIn.toString()} raw units of ${shortAddr(tokenIn)}) delivering to ${shortAddr(recipient)}`,
        };
      }
      case 'swapExactTokensForTokens': {
        const amountIn = BigInt(args[0] as bigint);
        const pathAddrs = (args[2] as readonly string[]) ?? [];
        const to = String(args[3]);
        const deadline = String(args[4]);
        const tokenIn = pathAddrs[0];
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: 'Uniswap V2 Router',
          functionName: 'swapExactTokensForTokens',
          selector,
          targetContract,
          tokenAddress: tokenIn,
          owner: txOwner,
          recipient: to,
          deadline,
          amountRaw: amountIn.toString(),
          summary: `Swap ${amountIn.toString()} raw units of ${shortAddr(tokenIn)} delivering output to ${shortAddr(to)}`,
        };
      }

      // Canonical Bridges & Across v3
      case 'depositEth': {
        const isArbInbox =
          chainId === 1 &&
          targetContract?.toLowerCase() === '0x4dbd4fc535ac27206064b68ffcf827b0a60bab3f';
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: isArbInbox ? 'Arbitrum One Delayed Inbox' : 'Bridge contract',
          functionName: 'ArbitrumInbox.depositEth()',
          selector,
          targetContract,
          owner: txOwner,
          recipient: txOwner,
          inputIsNative: true,
          isPartialDecode: !isArbInbox,
          bridgeDetails: {
            bridgeProtocol: isArbInbox ? 'Arbitrum One Delayed Inbox' : 'Unverified bridge contract',
            sourceChainId: chainId,
            destinationChainId: isArbInbox ? 42161 : undefined,
            destinationKnown: isArbInbox,
          },
          summary: isArbInbox
            ? `Initiate ETH bridge deposit to Arbitrum One via ${shortAddr(targetContract)} (completion not simulated)`
            : `Call depositEth() on ${shortAddr(targetContract)} (destination chain unverified)`,
        };
      }
      case 'depositETHTo': {
        const to = String(args[0]);
        const l1Match =
          chainId === 1 && targetContract
            ? CANONICAL_L1_BRIDGE_DESTINATIONS[targetContract.toLowerCase()]
            : undefined;
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: l1Match?.protocol ?? 'Bridge contract',
          functionName: 'Bridge.depositETHTo(address,uint32,bytes)',
          selector,
          targetContract,
          owner: txOwner,
          recipient: to,
          inputIsNative: true,
          isPartialDecode: !l1Match,
          bridgeDetails: {
            bridgeProtocol: l1Match?.protocol ?? 'Unverified bridge contract',
            sourceChainId: chainId,
            destinationChainId: l1Match?.destinationChainId,
            destinationKnown: Boolean(l1Match),
          },
          summary: l1Match
            ? `Initiate ETH bridge deposit to ${shortAddr(to)} via ${l1Match.protocol}`
            : `Bridge depositETHTo(${shortAddr(to)}) on ${shortAddr(targetContract)} (destination chain unverified)`,
        };
      }
      case 'depositERC20':
      case 'depositERC20To': {
        const l1Token = String(args[0]);
        const l2Token = String(args[1]);
        const isTo = decoded.functionName === 'depositERC20To';
        const to = isTo ? String(args[2]) : txOwner;
        const amt = BigInt((isTo ? args[3] : args[2]) as bigint);
        const l1Match =
          chainId === 1 && targetContract
            ? CANONICAL_L1_BRIDGE_DESTINATIONS[targetContract.toLowerCase()]
            : undefined;
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: l1Match?.protocol ?? 'Bridge contract',
          functionName: `Bridge.${decoded.functionName}`,
          selector,
          targetContract,
          tokenAddress: l1Token,
          owner: txOwner,
          recipient: to,
          amountRaw: amt.toString(),
          isPartialDecode: !l1Match,
          bridgeDetails: {
            bridgeProtocol: l1Match?.protocol ?? 'Unverified bridge contract',
            sourceChainId: chainId,
            destinationChainId: l1Match?.destinationChainId,
            destinationKnown: Boolean(l1Match),
            destinationTokenAddress: l2Token,
          },
          summary: l1Match
            ? `Initiate bridge deposit of ${amt.toString()} raw units of ${shortAddr(l1Token)} via ${l1Match.protocol} to ${shortAddr(to)}`
            : `Bridge ${amt.toString()} raw units of ${shortAddr(l1Token)} via ${shortAddr(targetContract)} (destination chain unverified)`,
        };
      }
      case 'depositV3': {
        const depositor = String(args[0]);
        const recipient = String(args[1]);
        const inputToken = String(args[2]);
        const outputToken = String(args[3]);
        const inputAmount = BigInt(args[4] as bigint);
        const outputAmount = BigInt(args[5] as bigint);
        const destChain = BigInt(args[6] as bigint);
        const fillDeadline = BigInt(args[9] as number | bigint);
        const verifiedAcrossPool =
          chainId !== undefined &&
          targetContract !== undefined &&
          CANONICAL_ACROSS_SPOKEPOOLS[chainId] === targetContract.toLowerCase();
        const destChainNum =
          destChain > 0n && destChain !== BigInt(chainId ?? 0) && destChain <= BigInt(Number.MAX_SAFE_INTEGER)
            ? Number(destChain)
            : undefined;
        const destinationKnown = Boolean(verifiedAcrossPool && destChainNum !== undefined);
        return {
          kind: 'PROTOCOL_CALL',
          protocolName: verifiedAcrossPool ? 'Across Protocol v3' : 'Bridge contract (depositV3)',
          functionName: 'Across.depositV3',
          selector,
          targetContract,
          tokenAddress: inputToken,
          outputTokenAddress: destinationKnown && outputToken !== ZERO_ADDRESS ? outputToken : undefined,
          owner: depositor,
          recipient,
          amountRaw: inputAmount.toString(),
          deadline: fillDeadline.toString(),
          isPartialDecode: !destinationKnown || args[11] !== '0x',
          bridgeDetails: {
            bridgeProtocol: verifiedAcrossPool ? 'Across Protocol v3' : 'Unverified depositV3 target',
            sourceChainId: chainId,
            destinationChainId: destinationKnown ? destChainNum : undefined,
            destinationKnown,
            destinationTokenAddress: outputToken !== ZERO_ADDRESS ? outputToken : undefined,
            destinationAmountRaw: outputAmount.toString(),
          },
          summary: destinationKnown
            ? `Across v3 bridge initiation: deposit ${inputAmount.toString()} raw units of ${shortAddr(inputToken)} to chain ${destChain.toString()} recipient ${shortAddr(recipient)}`
            : `depositV3 bridge call on ${shortAddr(targetContract)} (destination chain/contract unverified)`,
        };
      }
    }
  } catch {
    // Unknown selector or malformed ABI encoding -> honest UNANALYZED fallback
  }

  return {
    kind: 'UNKNOWN_CALLDATA',
    selector,
    targetContract,
    summary: `Unrecognized contract call (selector ${selector}) — cannot decode safely`,
  };
}

function parseBigIntQuantity(val?: string | number | bigint): bigint | null {
  if (typeof val === 'bigint') return val >= 0n ? val : null;
  if (typeof val === 'number') {
    return Number.isFinite(val) && val >= 0 ? BigInt(Math.trunc(val)) : null;
  }
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  if (!trimmed || trimmed === '0x' || trimmed === '0X') return 0n;
  try {
    const normalized =
      trimmed.startsWith('0x') || trimmed.startsWith('0X')
        ? `0x${trimmed.slice(2)}`
        : trimmed;
    const parsed = BigInt(normalized);
    return parsed >= 0n ? parsed : null;
  } catch {
    return null;
  }
}

function parseHexBigInt(val?: string | number): bigint {
  return parseBigIntQuantity(val) ?? 0n;
}
