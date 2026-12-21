import type { DecodedAction } from '../types';
import { isUnlimitedAmount, shortAddr } from './calldata';

interface EIP712Domain {
  name?: string;
  version?: string;
  chainId?: string | number;
  verifyingContract?: string;
}

interface ParsedTypedData {
  primaryType?: string;
  domain?: EIP712Domain;
  message?: Record<string, unknown>;
  types?: Record<string, unknown>;
}

export interface TypedDataDecodeOutput {
  decoded: DecodedAction;
  domainChainId?: number;
  verifyingContract?: string;
  domainName?: string;
  primaryType?: string;
}

function parseBigIntSafe(value: unknown): bigint | null {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return BigInt(value);
  if (typeof value === 'string' && value.trim().length > 0) {
    try {
      return BigInt(value.trim());
    } catch {
      return null;
    }
  }
  return null;
}

export function extractTypedDataPayload(params: unknown[]): ParsedTypedData | null {
  // Standard eth_signTypedData_v4 params: [signerAddress, jsonStringOrObject]
  // Some legacy dApps pass [jsonStringOrObject, signerAddress]
  for (const candidate of params) {
    if (typeof candidate === 'string' && candidate.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(candidate) as ParsedTypedData;
        if (parsed && typeof parsed === 'object') return parsed;
      } catch {
        // Not valid JSON
      }
    } else if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
      const obj = candidate as ParsedTypedData;
      if (obj.message || obj.domain || obj.primaryType) {
        return obj;
      }
    }
  }
  return null;
}

function extractSignerAddress(params: unknown[]): string | undefined {
  for (const candidate of params) {
    if (typeof candidate === 'string' && /^0x[0-9a-fA-F]{40}$/.test(candidate.trim())) {
      return candidate.trim();
    }
  }
  return undefined;
}

export function decodeTypedData(params: unknown[]): TypedDataDecodeOutput {
  const parsed = extractTypedDataPayload(params);
  const signerAddress = extractSignerAddress(params);
  if (!parsed || !parsed.message || typeof parsed.message !== 'object') {
    return {
      decoded: {
        kind: 'TYPED_DATA_GENERIC',
        summary: 'Malformed or unreadable EIP-712 typed data — cannot decode safely',
      },
    };
  }

  const primaryType = parsed.primaryType ?? '';
  const domain = parsed.domain ?? {};
  const msg = parsed.message;
  const verifyingContract =
    typeof domain.verifyingContract === 'string' ? domain.verifyingContract : undefined;
  const domainName = typeof domain.name === 'string' ? domain.name : undefined;

  let domainChainId: number | undefined;
  if (domain.chainId !== undefined) {
    const cid = Number(domain.chainId);
    if (Number.isFinite(cid)) domainChainId = cid;
  }

  // 1. EIP-2612 Permit (gasless ERC-20 approval)
  if (
    primaryType === 'Permit' &&
    typeof msg.spender === 'string' &&
    (msg.value !== undefined || msg.allowed !== undefined)
  ) {
    const spender = msg.spender;
    const owner = typeof msg.owner === 'string' ? msg.owner : undefined;
    const deadline = (typeof msg.allowed === 'boolean' ? msg.expiry : msg.deadline);
    const submission = deadline !== undefined ? String(deadline) : undefined;

    // DAI-style Permit uses `allowed: true/false` (unlimited if true)
    if (typeof msg.allowed === 'boolean') {
      return {
        domainChainId,
        verifyingContract,
        domainName,
        primaryType,
        decoded: {
          kind: 'EIP2612_PERMIT',
          functionName: 'Permit (DAI-style)',
          targetContract: verifyingContract,
          tokenAddress: verifyingContract,
          owner,
          spender,
          sigDeadline: submission === '0' ? ((1n << 256n) - 1n).toString() : submission,
          allowanceScope: 'persistent_erc20',
          approved: msg.allowed,
          isUnlimited: msg.allowed,
          summary: msg.allowed
            ? `Gasless Permit: authorize ${shortAddr(spender)} for UNLIMITED spending (ongoing once submitted)`
            : `Gasless Permit: revoke spending rights for ${shortAddr(spender)}`,
        },
      };
    }

    const val = parseBigIntSafe(msg.value);
    if (val === null || val < 0n || val >= 1n << 256n) {
      return { domainChainId, verifyingContract, domainName, primaryType,
        decoded: { kind: 'TYPED_DATA_GENERIC', targetContract: verifyingContract, spender,
          summary: 'Cannot verify permit amount' } };
    }
    const unlimited = isUnlimitedAmount(val, 256);
    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'EIP2612_PERMIT',
        functionName: 'Permit (EIP-2612)',
        targetContract: verifyingContract,
        tokenAddress: verifyingContract,
        owner,
        spender,
        amountRaw: val !== null ? val.toString() : String(msg.value),
        sigDeadline: submission,
        allowanceScope: 'persistent_erc20',
        isUnlimited: unlimited,
        summary: unlimited
          ? `Gasless EIP-2612 Permit: authorize ${shortAddr(spender)} for UNLIMITED token spending (ongoing once submitted)`
          : `Gasless EIP-2612 Permit: authorize ${shortAddr(spender)} to spend up to ${val !== null ? val.toString() : String(msg.value)} raw units`,
      },
    };
  }

  // 2. Uniswap Permit2 — PermitSingle
  if (
    primaryType === 'PermitSingle' &&
    typeof msg.spender === 'string' &&
    msg.details &&
    typeof msg.details === 'object'
  ) {
    const details = msg.details as Record<string, unknown>;
    const token = typeof details.token === 'string' ? details.token : undefined;
    const amount = parseBigIntSafe(details.amount);
    if (amount === null || amount < 0n || amount >= 1n << 160n) {
      return { domainChainId, verifyingContract, domainName, primaryType,
        decoded: { kind: 'TYPED_DATA_GENERIC', targetContract: verifyingContract, spender: msg.spender,
          summary: 'Cannot verify Permit2 amount' } };
    }
    const expiration = details.expiration !== undefined ? String(details.expiration) : undefined;
    const sigDeadline = msg.sigDeadline !== undefined ? String(msg.sigDeadline) : undefined;
    const unlimited = amount !== null ? isUnlimitedAmount(amount, 160) : false;

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'PERMIT2_SINGLE',
        functionName: 'Permit2.PermitSingle',
        targetContract: verifyingContract,
        tokenAddress: token,
        owner: signerAddress,
        spender: msg.spender,
        amountRaw: amount !== null ? amount.toString() : String(details.amount ?? ''),
        deadline: expiration,
        sigDeadline,
        allowanceScope: 'time_bounded_permit2',
        isUnlimited: unlimited,
        summary: unlimited
          ? `Gasless Permit2 signature: grant UNLIMITED allowance on ${shortAddr(token)} to ${shortAddr(msg.spender)}`
          : `Gasless Permit2 signature: approve ${shortAddr(msg.spender)} for ${amount?.toString() ?? 'unknown'} raw units of ${shortAddr(token)}`,
      },
    };
  }

  // 3. Uniswap Permit2 — PermitBatch
  if (
    primaryType === 'PermitBatch' &&
    typeof msg.spender === 'string' &&
    Array.isArray(msg.details)
  ) {
    const items = msg.details as Record<string, unknown>[];
    const hasUnlimited = items.some((d) => {
      const amt = parseBigIntSafe(d?.amount);
      return amt !== null && isUnlimitedAmount(amt, 160);
    });
    const subActions: DecodedAction[] = items.slice(0, 20).map((d) => {
      const token = typeof d?.token === 'string' ? d.token : undefined;
      const amt = parseBigIntSafe(d?.amount);
      const unl = amt !== null && isUnlimitedAmount(amt, 160);
      const itemExp = d?.expiration !== undefined ? String(d.expiration) : undefined;
      return {
        kind: 'PERMIT2_SINGLE',
        tokenAddress: token,
        spender: msg.spender as string,
        amountRaw: amt?.toString(),
        deadline: itemExp,
        allowanceScope: 'time_bounded_permit2',
        targetContract: verifyingContract,
        sigDeadline: msg.sigDeadline !== undefined ? String(msg.sigDeadline) : undefined,
        isUnlimited: unl,
        summary: unl
          ? `UNLIMITED Permit2 allowance for token ${shortAddr(token)}`
          : `Permit2 allowance (${amt?.toString() ?? '?'} raw units) for token ${shortAddr(token)}`,
      };
    });

    const sigDeadline = msg.sigDeadline !== undefined ? String(msg.sigDeadline) : undefined;
    const batchMaxExpiration = items.reduce<bigint | null>((acc, d) => {
      const exp = parseBigIntSafe(d?.expiration);
      if (exp === null) return acc;
      return acc === null || exp > acc ? exp : acc;
    }, null);

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'PERMIT2_BATCH',
        functionName: 'Permit2.PermitBatch',
        targetContract: verifyingContract,
        owner: signerAddress,
        spender: msg.spender,
        isUnlimited: hasUnlimited,
        deadline: batchMaxExpiration !== null ? batchMaxExpiration.toString() : undefined,
        sigDeadline,
        allowanceScope: 'time_bounded_permit2',
        subActions,
        summary: `Gasless Permit2 BATCH signature approving ${items.length} token(s) to ${shortAddr(msg.spender)}`,
      },
    };
  }

  // 4. Uniswap Permit2 — PermitTransferFrom / PermitBatchTransferFrom (SignatureTransfer: one-time nonce-bound transfer, NOT an ongoing standing allowance)
  if (
    primaryType === 'PermitBatchTransferFrom' ||
    (primaryType === 'PermitTransferFrom' && typeof msg.spender === 'string')
  ) {
    const permitted = msg.permitted as Record<string, unknown> | Record<string, unknown>[] | undefined;
    const items = Array.isArray(permitted) ? permitted : permitted ? [permitted] : [];
    if (primaryType === 'PermitBatchTransferFrom') {
      const spender = typeof msg.spender==='string' ? msg.spender : undefined;
      const sigDeadline = msg.deadline !== undefined ? String(msg.deadline) : undefined;
      // Keep positions even when a row is malformed. The aggregate flag describes the batch only.
      const subActions: DecodedAction[] = items.map((item) => {
        const tokenAddress = typeof item?.token === 'string' && /^0x[0-9a-f]{40}$/i.test(item.token)
          ? item.token : undefined;
        const raw = parseBigIntSafe(item?.amount);
        const amount = raw !== null && raw >= 0n && raw < (1n << 256n) ? raw : undefined;
        return {
          kind:'PERMIT2_TRANSFER_FROM', functionName:'Permit2.TokenPermissions',
          tokenAddress, spender, targetContract:verifyingContract, owner:signerAddress,
          amountRaw:amount?.toString(), isUnlimited:amount === undefined ? undefined : isUnlimitedAmount(amount,256),
          isPartialDecode:!tokenAddress || amount === undefined,
          allowanceScope:'one_time_permit2_transfer', sigDeadline,
          summary:'Permit2 one-time transfer item',
        };
      });
      const uint256 = (value:unknown) => {
        const n = parseBigIntSafe(value);
        return n !== null && n >= 0n && n < (1n << 256n);
      };
      const incomplete = !items.length || !Array.isArray(permitted) ||
        subActions.some(a=>a.isPartialDecode) || !spender || !/^0x[\da-f]{40}$/i.test(spender) ||
        !sigDeadline || !/^\d+$/.test(sigDeadline) || !uint256(msg.nonce) || !uint256(msg.deadline);
      return {domainChainId,verifyingContract,domainName,primaryType,decoded:{
        kind:'PERMIT2_TRANSFER_FROM',functionName:'Permit2.PermitBatchTransferFrom',
        spender,owner:signerAddress,targetContract:verifyingContract,subActions,
        sigDeadline,allowanceScope:'one_time_permit2_transfer',
        isUnlimited:subActions.some(a=>a.isUnlimited),isPartialDecode:incomplete,
        itemCount:items.length,summary:`Permit2 one-time transfer batch (${items.length} items)`,
      }};
    }
    const spender = typeof msg.spender === 'string' ? msg.spender : undefined;
    const first = items[0];
    const token = first && typeof first.token === 'string' ? first.token : undefined;
    const amount = first ? parseBigIntSafe(first.amount) : null;
    const hasUnlimited = items.some((it) => {
      const a = parseBigIntSafe(it?.amount);
      return a !== null && isUnlimitedAmount(a, 256);
    });
    const subDeadline = msg.deadline !== undefined ? String(msg.deadline) : undefined;

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'PERMIT2_TRANSFER_FROM',
        functionName: `Permit2.${primaryType}`,
        targetContract: verifyingContract,
        tokenAddress: token,
        owner: signerAddress,
        spender,
        amountRaw: amount?.toString(),
        isUnlimited: hasUnlimited,
        sigDeadline: subDeadline,
        allowanceScope: 'one_time_permit2_transfer',
        summary: hasUnlimited
          ? `Gasless Permit2 one-time SignatureTransfer authorizing UNLIMITED pull by ${shortAddr(spender)}`
          : `Gasless Permit2 one-time SignatureTransfer (${items.length > 1 ? `${items.length} tokens` : `${amount?.toString() ?? 'unknown'} raw units`}) by ${shortAddr(spender)}`,
      },
    };
  }

  // 5. Seaport / NFT Marketplace OrderComponents (common NFT drainer vector)
  if (primaryType === 'OrderComponents' && Array.isArray(msg.offer)) {
    const offer = msg.offer as Record<string, unknown>[];
    const consideration = Array.isArray(msg.consideration)
      ? (msg.consideration as Record<string, unknown>[])
      : [];
    const offerCount = offer.length;
    const considerationCount = consideration.length;
    const offerer = typeof msg.offerer === 'string' ? msg.offerer : undefined;
    const firstOfferToken =
      typeof offer[0]?.token === 'string' ? (offer[0].token as string) : undefined;
    const endTime = msg.endTime !== undefined ? String(msg.endTime) : undefined;

    const recipientSet = new Set<string>();
    let offererConsiderationCount = 0;

    for (const item of consideration) {
      const rec = typeof item?.recipient === 'string' ? item.recipient : undefined;
      if (rec) recipientSet.add(rec);
      const amt =
        parseBigIntSafe(item?.startAmount) ?? parseBigIntSafe(item?.endAmount) ?? 0n;
      if (amt > 0n) {
        if (!offerer || (rec && rec.toLowerCase() === offerer.toLowerCase())) {
          offererConsiderationCount += 1;
        }
      }
    }

    const recipients = Array.from(recipientSet);
    const zeroConsiderationToOfferer = offerCount > 0 && offererConsiderationCount === 0;
    const externalRecipient = recipients.find(
      (r) => !offerer || r.toLowerCase() !== offerer.toLowerCase(),
    );

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'SEAPORT_ORDER',
        functionName: 'Seaport.OrderComponents',
        targetContract: verifyingContract,
        tokenAddress: firstOfferToken,
        owner: offerer,
        recipient: zeroConsiderationToOfferer ? externalRecipient : undefined,
        deadline: endTime,
        seaportDetails: {
          offerCount,
          considerationCount,
          offererConsiderationCount,
          zeroConsiderationToOfferer,
          recipients,
        },
        summary: zeroConsiderationToOfferer
          ? `DANGER: Seaport order offering ${offerCount} asset(s) with 0 payment returning to your wallet`
          : `Marketplace order offering ${offerCount} asset(s) for ${considerationCount} consideration item(s) — verify price carefully`,
      },
    };
  }

  // 6. Blur NFT Marketplace Orders (single Order & bulk Merkle Root)
  if (
    primaryType === 'Order' &&
    msg.trader !== undefined &&
    msg.collection !== undefined &&
    msg.side !== undefined
  ) {
    const sideNum = Number(msg.side);
    const priceVal = parseBigIntSafe(msg.price);
    const collection = typeof msg.collection === 'string' ? msg.collection : undefined;
    const trader = typeof msg.trader === 'string' ? msg.trader : undefined;
    const expiration =
      msg.expirationTime !== undefined ? String(msg.expirationTime) : undefined;
    const isZeroOrDustSell = sideNum === 1 && (priceVal === null || priceVal <= 1000n);

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'BLUR_ORDER',
        functionName: 'Blur.Order',
        targetContract: verifyingContract,
        tokenAddress: collection,
        owner: trader,
        amountRaw: priceVal !== null ? priceVal.toString() : undefined,
        approved: isZeroOrDustSell,
        deadline: expiration,
        summary: isZeroOrDustSell
          ? `DANGER: Blur sell order listing NFT from ${shortAddr(collection)} for 0 / dust price`
          : `Blur marketplace ${sideNum === 1 ? 'sell listing' : 'buy bid'} on collection ${shortAddr(collection)}`,
      },
    };
  }

  if (primaryType === 'Root' && msg.root !== undefined) {
    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'BLUR_ORDER',
        functionName: 'Blur.BulkOrderRoot',
        targetContract: verifyingContract,
        rawPreview: String(msg.root).slice(0, 74),
        summary:
          'Blur bulk Merkle root signature — signs multiple hidden NFT orders inside a single root hash',
      },
    };
  }

  // 6b. CoW Protocol / Gnosis Protocol v2 Swap Intent Order (GPv2Order.Data)
  if (
    primaryType === 'Order' &&
    typeof msg.sellToken === 'string' &&
    typeof msg.buyToken === 'string' &&
    msg.sellAmount !== undefined &&
    msg.buyAmount !== undefined
  ) {
    const ZERO_ADDR = '0x0000000000000000000000000000000000000000';
    const sellToken = msg.sellToken;
    const buyToken = msg.buyToken;
    const sellVal = parseBigIntSafe(msg.sellAmount) ?? 0n;
    const buyVal = parseBigIntSafe(msg.buyAmount) ?? 0n;
    const feeVal = parseBigIntSafe(msg.feeAmount);
    const rawReceiver = typeof msg.receiver === 'string' ? msg.receiver : undefined;
    const validTo = msg.validTo !== undefined ? String(msg.validTo) : undefined;
    const orderKind = typeof msg.kind === 'string' ? msg.kind : undefined;

    const isZeroReceiver = !rawReceiver || rawReceiver.toLowerCase() === ZERO_ADDR;
    const thirdPartyReceiver = Boolean(
      !isZeroReceiver &&
        rawReceiver &&
        (!signerAddress || rawReceiver.toLowerCase() !== signerAddress.toLowerCase()),
    );
    const zeroBuyAmount = sellVal > 0n && buyVal <= 0n;

    return {
      domainChainId,
      verifyingContract,
      domainName,
      primaryType,
      decoded: {
        kind: 'COW_ORDER',
        functionName: 'GPv2Order.Order',
        targetContract: verifyingContract,
        tokenAddress: sellToken,
        owner: signerAddress,
        recipient: thirdPartyReceiver ? rawReceiver : signerAddress,
        amountRaw: sellVal.toString(),
        deadline: validTo,
        cowOrderDetails: {
          sellToken,
          buyToken,
          sellAmountRaw: sellVal.toString(),
          buyAmountRaw: buyVal.toString(),
          feeAmountRaw: feeVal !== null ? feeVal.toString() : undefined,
          receiver: rawReceiver,
          thirdPartyReceiver,
          zeroBuyAmount,
          orderKind,
        },
        summary: zeroBuyAmount
          ? `DANGER: CoW Swap order selling ${sellVal.toString()} raw units of ${shortAddr(sellToken)} for 0 output`
          : thirdPartyReceiver
            ? `WARNING: CoW Swap order sending output tokens to third-party receiver ${shortAddr(rawReceiver)}`
            : `CoW Protocol swap order: sell ${sellVal.toString()} raw units of ${shortAddr(sellToken)} for at least ${buyVal.toString()} raw units of ${shortAddr(buyToken)}`,
      },
    };
  }

  // 7. Generic / Unrecognized EIP-712 typed data
  return {
    domainChainId,
    verifyingContract,
    domainName,
    primaryType,
    decoded: {
      kind: 'TYPED_DATA_GENERIC',
      functionName: primaryType ? `EIP-712: ${primaryType}` : 'EIP-712 Typed Data',
      targetContract: verifyingContract,
      rawPreview: JSON.stringify(msg).slice(0, 240),
      summary: `Unrecognized EIP-712 signature (${primaryType || 'unknown primaryType'}) — review fields manually`,
    },
  };
}
