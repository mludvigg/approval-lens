import { decodeFunctionData, parseAbi, type Hex } from 'viem';
import type { DecodedAction } from '../types';

const MAX_CALLDATA_CHARS = 256_000;
const MAX_MULTICALL_DEPTH = 3;

// >= 2^255 is treated as effectively unlimited for ERC-20 uint256 allowances
export const UNLIMITED_UINT256_THRESHOLD = 1n << 255n;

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
]);

export const UNLIMITED_UINT160_THRESHOLD = 1n << 159n;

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
  to?: string;
  from?: string;
  data?: string;
  input?: string;
  value?: string;
  type?: string | number;
  authorizationList?: Eip7702AuthItem[];
  authorizations?: Eip7702AuthItem[];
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

export function decodeWalletSendCalls(params: unknown[]): {
  decoded: DecodedAction;
  batchChainIdHex?: string;
} {
  const payload = (params[0] ?? {}) as WalletSendCallsPayload;
  const calls = Array.isArray(payload.calls) ? payload.calls : [];
  const owner = typeof payload.from === 'string' ? payload.from : undefined;
  const batchChainIdHex =
    typeof payload.chainId === 'string' ? payload.chainId : undefined;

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
    decodeTransaction({
      ...call,
      from: call.from ?? owner,
    }),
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
      owner,
      targetContract: primarySubTarget,
      subActions,
      summary: `EIP-5792 wallet_sendCalls batch containing ${calls.length} transaction(s)`,
    },
  };
}

export function decodeTransaction(tx: TxLike): DecodedAction {
  const data = tx.data ?? tx.input ?? '0x';
  const target = typeof tx.to === 'string' ? tx.to : undefined;
  const valBigInt = parseHexBigInt(tx.value);
  const owner = typeof tx.from === 'string' ? tx.from : undefined;
  const authInfo = extractEip7702Details(tx);

  if (authInfo.is7702) {
    const primaryDelegate = authInfo.delegates[0];
    const hasInnerCalldata = Boolean(data && data !== '0x' && data !== '0x0');
    const innerActions = hasInnerCalldata ? [decodeCalldata(data, target, 0)] : undefined;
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

  if (!data || data === '0x' || data === '0x0') {
    return {
      kind: 'NATIVE_TRANSFER',
      targetContract: target,
      recipient: target,
      owner,
      amountRaw: valBigInt.toString(),
      summary: target
        ? `Send native currency (${valBigInt.toString()} wei) to ${shortAddr(target)}`
        : 'Contract creation or empty transaction',
    };
  }

  const decoded = decodeCalldata(data, target, 0);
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
): DecodedAction {
  if (!isHexString(rawData) || rawData.length < 10) {
    return {
      kind: 'UNKNOWN_CALLDATA',
      targetContract,
      rawPreview: typeof rawData === 'string' ? rawData.slice(0, 66) : '',
      summary: 'Malformed or truncated calldata (cannot be decoded)',
    };
  }

  if (rawData.length > MAX_CALLDATA_CHARS) {
    return {
      kind: 'UNKNOWN_CALLDATA',
      targetContract,
      selector: rawData.slice(0, 10),
      rawPreview: `${rawData.slice(0, 66)}… (${rawData.length} chars)`,
      summary: `Oversized calldata (${Math.floor((rawData.length - 2) / 2)} bytes) exceeded safe decoding limit`,
    };
  }

  const selector = rawData.slice(0, 10).toLowerCase();

  try {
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
          .map((subCall) => decodeCalldata(subCall, targetContract, depth + 1));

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
          const subDecoded = decodeCalldata(subData, subTarget, depth + 1);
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
    }
  } catch {
    // Unknown selector or malformed ABI encoding -> honest UNANALYZED fallback
  }

  return {
    kind: 'UNKNOWN_CALLDATA',
    selector,
    targetContract,
    rawPreview: rawData.length > 74 ? `${rawData.slice(0, 74)}…` : rawData,
    summary: `Unrecognized contract call (selector ${selector}) — cannot decode safely`,
  };
}

function parseHexBigInt(val?: string): bigint {
  if (!val || typeof val !== 'string') return 0n;
  try {
    return BigInt(val);
  } catch {
    return 0n;
  }
}
