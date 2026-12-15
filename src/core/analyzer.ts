import { lookupAbiAndDecode, type CachedAbiEntry } from './abiLookup';
import {
  decodeDirectAuthorization,
  decodeTransaction,
  decodeWalletSendCalls,
  extractExplicitTxChainId,
  extractTxGasEstimate,
  shortAddr,
  ZERO_ADDRESS,
  type TxLike,
} from './decoders/calldata';
import { decodePersonalSign, decodeRawEthSign } from './decoders/messages';
import { decodeTypedData } from './decoders/typedData';
import {
  formatDeadline,
  formatTokenAmount,
  isDeadlineExpired,
  sortFindingsBySeverity,
} from './format';
import { evaluateMainnetPolicy, SEPOLIA_POLICY, withinSepoliaPolicy } from './networkPolicy';
import { getNativeCurrencySymbol } from './networks';
import {
  checkMaliciousAddress,
  checkMaliciousDomain,
  getReputationVersion,
  lookupKnownContract,
  lookupWrongChainContract,
} from './reputation';
import { fetchOnChainContext } from './rpc';
import type {
  DecodedAction,
  GasEstimateInfo,
  InspectionRequest,
  InspectionResult,
  RiskFinding,
  Verdict,
} from './types';

export interface AnalyzeOptions {
  enforceSepoliaOnly?: boolean;
  mainnetPolicy?: boolean;
  rpcEnrichmentEnabled?: boolean;
  abiLookupEnabled?: boolean;
  customRpcUrl?: string;
  fetchImpl?: typeof fetch;
  abiCache?: Map<string, CachedAbiEntry | string | null>;
  nowMs?: number;
}

function parseChainIdHex(hex?: string): number | undefined {
  if (!hex || typeof hex !== 'string') return undefined;
  const parsed = Number.parseInt(hex, 16);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function flattenActions(action: DecodedAction): DecodedAction[] {
  const out: DecodedAction[] = [action];
  if (action.subActions) {
    for (const sub of action.subActions) {
      out.push(...flattenActions(sub));
    }
  }
  return out;
}

function extractOwner(request: InspectionRequest, decoded: DecodedAction): string | undefined {
  if (decoded.owner) return decoded.owner;
  if (request.method === 'eth_sendTransaction') {
    const tx = request.params[0] as TxLike | undefined;
    if (tx && typeof tx.from === 'string') return tx.from;
  }
  if (request.method.startsWith('eth_signTypedData')) {
    const first = request.params[0];
    if (typeof first === 'string' && /^0x[0-9a-fA-F]{40}$/.test(first)) {
      return first;
    }
  }
  return undefined;
}

export async function analyzeRequest(
  request: InspectionRequest,
  options: AnalyzeOptions = {},
): Promise<InspectionResult> {
  const findings: RiskFinding[] = [];
  const limitations: string[] = [
    'Approval Lens does not execute full EVM state simulation or audit arbitrary contract bytecode.',
    'Absence of known risk flags does NOT guarantee that a website or contract is safe.',
  ];

  const activeChainId = parseChainIdHex(request.chainIdHex);
  const nativeSymbol = getNativeCurrencySymbol(activeChainId);

  if (options.enforceSepoliaOnly && !withinSepoliaPolicy(request)) {
    return {
      request,
      blockedByNetworkPolicy: true,
      policyMode: 'sepolia_closed_beta',
      verdict: 'HIGH_RISK',
      headline: SEPOLIA_POLICY.title,
      decoded: { kind: 'UNKNOWN_CALLDATA', summary: SEPOLIA_POLICY.explanation },
      findings: [SEPOLIA_POLICY],
      limitations,
      networkLog: [],
      onChain: { rpcEnabled: false, chainId: activeChainId },
      gasEstimate: { status: 'not_applicable', nativeSymbol },
      reputationVersion: getReputationVersion(),
    };
  }

  // 1. Decode payload according to RPC method
  let decoded: DecodedAction;
  let domainChainId: number | undefined;
  let explicitTxChainId: number | undefined;
  let gasEstimate: GasEstimateInfo = { status: 'not_applicable', nativeSymbol };

  if (request.method === 'eth_sendTransaction') {
    const tx = (request.params[0] ?? {}) as TxLike;
    decoded = decodeTransaction(tx, activeChainId);
    explicitTxChainId = extractExplicitTxChainId(tx);
    gasEstimate = extractTxGasEstimate(tx, activeChainId);
  } else if (request.method === 'wallet_sendCalls') {
    const batchOut = decodeWalletSendCalls(request.params);
    decoded = batchOut.decoded;
    if (batchOut.batchChainIdHex) {
      domainChainId = parseChainIdHex(batchOut.batchChainIdHex);
    }
  } else if (
    request.method === 'wallet_signAuthorization' ||
    request.method === 'eth_signAuthorization'
  ) {
    decoded = decodeDirectAuthorization(request.params);
  } else if (
    request.method === 'eth_signTypedData_v4' ||
    request.method === 'eth_signTypedData_v3' ||
    request.method === 'eth_signTypedData'
  ) {
    const typed = decodeTypedData(request.params);
    decoded = typed.decoded;
    domainChainId = typed.domainChainId;
  } else if (request.method === 'personal_sign') {
    decoded = decodePersonalSign(request.params);
  } else {
    decoded = decodeRawEthSign(request.params);
  }

  const allActions = flattenActions(decoded);
  const primarySpender = allActions.find((a) => a.spender)?.spender;
  const primaryToken = allActions.find((a) => a.tokenAddress)?.tokenAddress;
  const primaryTarget = decoded.targetContract ?? primaryToken;
  const owner = extractOwner(request, decoded);

  // 2. Origin & iframe checks (Chrome-verified origin)
  const badDomain = checkMaliciousDomain(request.origin);
  if (badDomain) {
    findings.push({
      id: 'KNOWN_MALICIOUS_ORIGIN',
      severity: 'CRITICAL',
      title: `Known malicious origin: ${badDomain.label}`,
      explanation: `${badDomain.reason} Matched origin: ${request.origin}`,
      source: 'local_reputation',
      details: { origin: request.origin, domain: badDomain.domain },
    });
  }

  if (request.topLevelOrigin && request.topLevelOrigin !== request.origin) {
    findings.push({
      id: 'CROSS_ORIGIN_IFRAME',
      severity: 'HIGH',
      title: 'Wallet request initiated from a cross-origin iframe',
      explanation: `Embedded frame (${request.origin}) triggered a signing prompt inside top-level page (${request.topLevelOrigin}). Verify you trust both origins.`,
      source: 'browser_context',
      details: {
        frameOrigin: request.origin,
        topLevelOrigin: request.topLevelOrigin,
      },
    });
  }

  // 3. Domain chainId mismatch on EIP-712 signatures & Mainnet network/SIWE checks
  if (
    domainChainId !== undefined &&
    activeChainId !== undefined &&
    domainChainId !== activeChainId
  ) {
    findings.push({
      id: 'EIP712_CHAIN_MISMATCH',
      severity: 'HIGH',
      title: 'Signature chain ID does not match active wallet network',
      explanation: `Your wallet is connected to chain ${activeChainId}, but the signed message specifies chain ${domainChainId}. Attackers sometimes request Mainnet permits while you think you are on a testnet.`,
      source: 'local_decoder',
      details: { activeChainId, domainChainId },
    });
  }

  for (const policyFinding of evaluateMainnetPolicy({
    request,
    decoded,
    activeChainId,
    explicitTxChainId,
    domainChainId,
  })) {
    findings.push(policyFinding);
  }

  if (gasEstimate.status === 'dapp_supplied') {
    const maxPossible = gasEstimate.maxPossibleFeeWei
      ? BigInt(gasEstimate.maxPossibleFeeWei)
      : 0n;
    const maxFeeRate = BigInt(
      gasEstimate.maxFeePerGasWei ?? gasEstimate.gasPriceWei ?? '0',
    );
    if (maxPossible >= 50_000_000_000_000_000n || maxFeeRate >= 500_000_000_000n) {
      const feeHuman =
        maxPossible > 0n
          ? formatTokenAmount(maxPossible.toString(), 18, nativeSymbol, false)
          : formatTokenAmount(maxFeeRate.toString(), 9, 'gwei', false);
      findings.push({
        id: 'EXCESSIVE_GAS_FEE',
        severity: 'HIGH',
        title: `Unusually high transaction fee parameters supplied (${feeHuman})`,
        explanation:
          'The dApp supplied unusually high maxFeePerGas / gasPrice values that can consume substantial native balance even on a 0-value call.',
        source: 'local_decoder',
        details: {
          maxPossibleFeeWei: gasEstimate.maxPossibleFeeWei ?? null,
          maxFeePerGasWei: gasEstimate.maxFeePerGasWei ?? null,
        },
      });
    }
  }

  const reputationChainId = domainChainId ?? activeChainId;
  const nowMs = options.nowMs ?? Date.now();

  // 4. Local address reputation checks (strictly scoped by effective chainId)
  // Deduplicate by normalized address so identical targetContract & tokenAddress (e.g. USDC) never emit duplicate [INFO] cards.
  const checkedAddresses = new Set<string>();
  for (const act of allActions) {
    const sameTokenAndTarget =
      Boolean(act.tokenAddress) &&
      Boolean(act.targetContract) &&
      act.tokenAddress!.toLowerCase() === act.targetContract!.toLowerCase();

    const candidates: Array<{ role: string; address?: string }> = [
      { role: 'spender', address: act.spender },
      { role: 'recipient', address: act.recipient },
      { role: sameTokenAndTarget ? 'token' : 'token', address: act.tokenAddress },
      { role: 'buy token', address: act.cowOrderDetails?.buyToken },
      { role: 'target contract', address: act.targetContract },
      ...(act.eip7702Details?.delegates ?? []).map((addr) => ({
        role: 'delegated EOA implementation',
        address: addr,
      })),
    ];
    for (const { role, address } of candidates) {
      if (!address) continue;
      const normalizedAddr = address.toLowerCase();
      if (checkedAddresses.has(normalizedAddr)) continue;
      checkedAddresses.add(normalizedAddr);

      const isRevocationAction =
        (act.kind === 'ERC20_APPROVE' && act.amountRaw === '0') ||
        (act.kind === 'NFT_SET_APPROVAL_FOR_ALL' && act.approved === false) ||
        act.kind === 'ERC20_DECREASE_ALLOWANCE';

      const badAddr = checkMaliciousAddress(address);
      if (badAddr) {
        if (role === 'spender' && isRevocationAction) {
          findings.push({
            id: 'REVOKING_FLAGGED_SPENDER',
            severity: 'INFO',
            title: `Revoking permission for flagged ${role}: ${badAddr.label}`,
            explanation: `This transaction removes or reduces spending access previously held by flagged address ${shortAddr(address)}. Revoking permissions does not grant new asset access.`,
            source: 'local_reputation',
            details: { role, address },
          });
        } else {
          findings.push({
            id: 'KNOWN_MALICIOUS_ADDRESS',
            severity: 'CRITICAL',
            title: `Malicious ${role}: ${badAddr.label}`,
            explanation: `${badAddr.reason} (${shortAddr(address)})`,
            source: 'local_reputation',
            details: { role, address },
          });
        }
      }

      if (
        normalizedAddr === ZERO_ADDRESS &&
        act.kind !== 'SEAPORT_ORDER' &&
        act.kind !== 'COW_ORDER'
      ) {
        const burnsAssets =
          (act.kind === 'NATIVE_TRANSFER' && BigInt(act.amountRaw || '0') > 0n) ||
          ((act.kind === 'ERC20_TRANSFER' ||
            act.kind === 'ERC20_TRANSFER_FROM' ||
            act.kind === 'NFT_TRANSFER') &&
            role === 'recipient') ||
          ((act.kind === 'ERC20_APPROVE' || act.kind === 'EIP2612_PERMIT') &&
            role === 'spender' &&
            BigInt(act.amountRaw || '0') > 0n);

        findings.push({
          id: 'ZERO_ADDRESS_INTERACTION',
          severity: burnsAssets ? 'CRITICAL' : 'HIGH',
          title: burnsAssets
            ? `Explicit zero-address burn (${role}: 0x0000…0000)`
            : `Request explicitly targets the zero address (${role}: 0x0000…0000)`,
          explanation: burnsAssets
            ? `The request payload explicitly sets ${role} to the zero/burn address (0x0000…0000). Assets or transfers sent to 0x0000…0000 are permanently irrecoverable.`
            : `The original request payload explicitly specified 0x0000…0000 as ${role} (never substituted by Approval Lens). Transactions targeting 0x0000…0000 burn value or fail rather than deploying contracts.`,
          source: 'local_decoder',
          details: { role, address },
        });
      }

      const known = lookupKnownContract(address, reputationChainId);
      if (known) {
        findings.push({
          id: 'KNOWN_CONTRACT_LABEL',
          severity: 'INFO',
          title: `Recognized ${role}: ${known.name}`,
          explanation: known.note,
          source: 'local_reputation',
          details: { role, address, name: known.name },
        });
      } else {
        const wrongChainMatch = lookupWrongChainContract(address, reputationChainId);
        if (wrongChainMatch) {
          const expectedChains = (wrongChainMatch.chainIds ?? []).join(', ');
          findings.push({
            id: 'KNOWN_CONTRACT_CHAIN_MISMATCH',
            severity: 'MEDIUM',
            title: `Unverified ${role} on chain ${reputationChainId}: address matches ${wrongChainMatch.name} from chain ${expectedChains}`,
            explanation: `Address ${shortAddr(address)} is registered locally as ${wrongChainMatch.name} on chain ${expectedChains}, NOT chain ${reputationChainId}. Local token metadata and trust badge were withheld because non-CREATE2 addresses on another chain may be undeployed or controlled by a different entity.`,
            source: 'local_reputation',
            details: {
              role,
              address,
              expectedName: wrongChainMatch.name,
              expectedChains,
              activeChainId: reputationChainId ?? null,
            },
          });
        }
      }
    }
  }

  // 5. Permission & signature risk rules across decoded action tree
  const isMulticall = decoded.kind === 'MULTICALL';
  for (const act of allActions) {
    const nestedNote =
      isMulticall && act !== decoded
        ? ' This permission was discovered nested inside a multicall batch.'
        : '';

    if (act.kind === 'EIP7702_AUTHORIZATION') {
      const delegateList = act.eip7702Details?.delegates ?? [];
      const primaryDelegate = delegateList[0] ?? act.targetContract;
      findings.push({
        id: 'EIP7702_EOA_DELEGATION',
        severity: 'CRITICAL',
        title: 'EIP-7702 EOA wallet code delegation requested',
        explanation: `This request delegates smart-contract execution authority directly onto your EOA wallet (${primaryDelegate ? shortAddr(primaryDelegate) : 'unspecified implementation'}). A malicious or compromised implementation can sweep all ETH, ERC-20 tokens, and NFTs from your wallet.${nestedNote}`,
        source: 'local_decoder',
        details: {
          delegate: primaryDelegate ?? null,
          count: act.eip7702Details?.authorizationCount ?? 1,
        },
      });

      if (act.eip7702Details?.hasCrossChainWildcard) {
        findings.push({
          id: 'EIP7702_CROSS_CHAIN_ZERO_ID',
          severity: 'CRITICAL',
          title: 'Cross-chain wildcard EIP-7702 delegation (chainId = 0)',
          explanation:
            'This EIP-7702 authorization specifies chainId 0, making your signed EOA code delegation valid and replayable across EVERY EVM network simultaneously (Ethereum Mainnet, Base, Arbitrum, Optimism, Polygon, and testnets).',
          source: 'local_decoder',
          details: {
            delegate: primaryDelegate ?? null,
          },
        });
      }
    }

    if (act.kind === 'RAW_ETH_SIGN') {
      findings.push({
        id: 'RAW_ETH_SIGN',
        severity: 'CRITICAL',
        title: 'Dangerous blind signature (eth_sign)',
        explanation:
          'eth_sign signs an opaque 32-byte hash without human-readable structure. Legitimate modern dApps rarely require raw eth_sign because it can authorize arbitrary transactions.',
        source: 'local_decoder',
      });
    }

    if (
      (act.kind === 'ERC20_APPROVE' || act.kind === 'ERC20_INCREASE_ALLOWANCE') &&
      act.isUnlimited
    ) {
      findings.push({
        id: isMulticall ? 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL' : 'UNLIMITED_ERC20_APPROVAL',
        severity: 'HIGH',
        title: isMulticall
          ? 'Unlimited ERC-20 approval hidden inside multicall'
          : 'Unlimited ERC-20 token approval requested',
        explanation: `Grants ${shortAddr(act.spender)} permission to spend your ENTIRE balance (now and in the future) of this token until revoked.${nestedNote}`,
        source: 'local_decoder',
        details: { spender: act.spender ?? null, amountRaw: act.amountRaw ?? null },
      });
    }

    if (act.kind === 'NFT_SET_APPROVAL_FOR_ALL' && act.approved) {
      findings.push({
        id: 'NFT_APPROVAL_FOR_ALL',
        severity: 'HIGH',
        title: 'Full NFT collection transfer approval (setApprovalForAll)',
        explanation: `Allows ${shortAddr(act.spender)} to transfer EVERY NFT you hold in collection ${shortAddr(act.targetContract)} without further confirmation.${nestedNote}`,
        source: 'local_decoder',
        details: { operator: act.spender ?? null, collection: act.targetContract ?? null },
      });
    }

    if (act.kind === 'EIP2612_PERMIT') {
      findings.push({
        id: act.isUnlimited ? 'GASLESS_PERMIT_UNLIMITED' : 'GASLESS_PERMIT',
        severity: act.isUnlimited ? 'HIGH' : 'MEDIUM',
        title: act.isUnlimited
          ? 'Gasless EIP-2612 Permit grants UNLIMITED approval'
          : 'Gasless EIP-2612 Permit grants token spending rights',
        explanation: `Even though this is an off-chain signature (no gas fee now), anyone holding it can submit it on-chain to let ${shortAddr(act.spender)} spend your tokens.`,
        source: 'local_decoder',
        details: {
          spender: act.spender ?? null,
          amountRaw: act.amountRaw ?? null,
          deadline: act.deadline ?? null,
        },
      });
    }

    if (
      act.kind === 'PERMIT2_SINGLE' ||
      act.kind === 'PERMIT2_BATCH' ||
      act.kind === 'PERMIT2_TRANSFER_FROM'
    ) {
      // Avoid duplicating per sub-action when parent is PERMIT2_BATCH
      if (!(decoded.kind === 'PERMIT2_BATCH' && act !== decoded)) {
        findings.push({
          id: act.isUnlimited ? 'PERMIT2_UNLIMITED' : 'PERMIT2_SIGNATURE',
          severity: 'HIGH',
          title:
            act.kind === 'PERMIT2_BATCH'
              ? 'Gasless Permit2 BATCH approval across multiple tokens'
              : act.isUnlimited
                ? 'Gasless Permit2 signature grants UNLIMITED token allowance'
                : 'Gasless Permit2 signature authorizes token spending',
          explanation: `Permit2 signatures let ${shortAddr(act.spender)} pull tokens you previously approved to Uniswap Permit2 without paying gas up front. Confirm the spender address carefully.`,
          source: 'local_decoder',
          details: {
            spender: act.spender ?? null,
            deadline: act.deadline ?? null,
          },
        });
      }
    }

    if (act.kind === 'SEAPORT_ORDER') {
      if (act.seaportDetails?.zeroConsiderationToOfferer) {
        findings.push({
          id: 'SEAPORT_ZERO_CONSIDERATION_DRAIN',
          severity: 'CRITICAL',
          title: 'Seaport order gives away assets for 0 payment',
          explanation:
            'Your wallet offers NFT(s) or token(s), while consideration items pay 0 back to your address. Attackers use zero-consideration Seaport orders to steal NFTs off-chain without gas.',
          source: 'local_decoder',
          details: {
            offerCount: act.seaportDetails.offerCount,
            considerationCount: act.seaportDetails.considerationCount,
            offererConsiderationCount: act.seaportDetails.offererConsiderationCount,
          },
        });
      } else {
        findings.push({
          id: 'SEAPORT_ORDER_SIGNATURE',
          severity: 'HIGH',
          title: 'Off-chain NFT marketplace order (Seaport)',
          explanation:
            'Signing a Seaport order can list or transfer your NFTs for whatever consideration is specified in the payload. Verify consideration items and amounts carefully.',
          source: 'local_decoder',
        });
      }
    }

    if (act.kind === 'BLUR_ORDER') {
      if (act.functionName === 'Blur.Order' && act.approved === true) {
        findings.push({
          id: 'BLUR_ZERO_PRICE_DRAIN',
          severity: 'CRITICAL',
          title: 'Blur sell order lists NFT for 0 or dust price',
          explanation:
            'Signing this Blur listing offers your NFT for 0 (or <= 1000 wei), allowing anyone to sweep your NFT virtually for free.',
          source: 'local_decoder',
          details: {
            collection: act.tokenAddress ?? null,
            priceRaw: act.amountRaw ?? '0',
          },
        });
      } else if (act.functionName === 'Blur.BulkOrderRoot') {
        findings.push({
          id: 'BLUR_BULK_ROOT_SIGNATURE',
          severity: 'HIGH',
          title: 'Blur bulk Merkle root hides individual NFT listing prices',
          explanation:
            'A Blur Root signature authorizes an entire Merkle tree of NFT orders at once. Individual item prices cannot be verified from the root hash alone.',
          source: 'local_decoder',
        });
      } else {
        findings.push({
          id: 'BLUR_ORDER_SIGNATURE',
          severity: 'HIGH',
          title: 'Off-chain NFT marketplace order (Blur)',
          explanation:
            'Signing a Blur marketplace order authorizes NFT transfers or bids according to the signed parameters. Verify collection and price carefully.',
          source: 'local_decoder',
        });
      }
    }

    if (act.kind === 'COW_ORDER') {
      if (act.cowOrderDetails?.zeroBuyAmount) {
        findings.push({
          id: 'COW_ZERO_BUY_DRAIN',
          severity: 'CRITICAL',
          title: 'CoW Protocol order sells tokens for 0 output',
          explanation:
            'Signing this GPv2Order authorizes selling your tokens while requiring 0 buy tokens in return — allowing an attacker to sweep your sold tokens for free.',
          source: 'local_decoder',
          details: {
            sellToken: act.cowOrderDetails.sellToken,
            sellAmountRaw: act.cowOrderDetails.sellAmountRaw,
          },
        });
      } else if (act.cowOrderDetails?.thirdPartyReceiver) {
        findings.push({
          id: 'COW_THIRD_PARTY_RECEIVER',
          severity: 'HIGH',
          title: 'CoW Protocol swap output sent to a different wallet address',
          explanation: `Output tokens from this CoW Swap order are routed to third-party receiver ${shortAddr(act.cowOrderDetails.receiver)} instead of your wallet. Verify you control this recipient.`,
          source: 'local_decoder',
          details: {
            receiver: act.cowOrderDetails.receiver ?? null,
          },
        });
      } else {
        findings.push({
          id: 'COW_INTENT_ORDER',
          severity: 'MEDIUM',
          title: 'Off-chain CoW Protocol swap order (GPv2Order)',
          explanation:
            'Signing this off-chain intent authorizes CoW Protocol solvers to swap your approved sell tokens for at least the minimum buy amount before expiration.',
          source: 'local_decoder',
          details: {
            sellToken: act.cowOrderDetails?.sellToken ?? null,
            buyToken: act.cowOrderDetails?.buyToken ?? null,
          },
        });
      }
    }

    if (act.kind === 'CONTRACT_DEPLOYMENT') {
      findings.push({
        id: 'CONTRACT_DEPLOYMENT',
        severity: 'MEDIUM',
        title: `Smart contract deployment (${act.bytecodeBytes ?? 0} bytes initcode)`,
        explanation:
          'This transaction omits the destination (to) address to deploy a brand-new smart contract from bytecode. Approval Lens does not decompile or simulate raw EVM constructor bytecode.',
        source: 'local_decoder',
        details: { bytecodeBytes: act.bytecodeBytes ?? 0 },
      });
    }

    if (
      act.kind === 'PROTOCOL_CALL' &&
      act.recipient &&
      owner &&
      act.recipient.toLowerCase() !== owner.toLowerCase()
    ) {
      findings.push({
        id: 'THIRD_PARTY_RECIPIENT',
        severity: 'HIGH',
        title: `${act.protocolName ?? 'Protocol'} output/position routed to a different address`,
        explanation: `This ${act.protocolName ?? 'protocol'} call specifies recipient ${shortAddr(act.recipient)} instead of your active wallet (${shortAddr(owner)}). Verify you control this destination address.`,
        source: 'local_decoder',
        details: { recipient: act.recipient, owner },
      });
    }

    if (act.kind === 'UNKNOWN_CALLDATA') {
      findings.push({
        id: 'OPAQUE_CALLDATA',
        severity: 'MEDIUM',
        title: 'No verified ABI matched function selector',
        explanation: `Selector ${act.selector ?? '(none)'} did not match any verified ABI definition. Approval Lens refuses to guess unverified contract logic.${nestedNote}`,
        source: 'local_decoder',
        details: { selector: act.selector ?? null },
      });
    }

    // Flag already-expired permission / signature deadlines without downgrading underlying risk flags
    const expiredDeadlineRaw = isDeadlineExpired(act.deadline, nowMs)
      ? act.deadline
      : isDeadlineExpired(act.sigDeadline, nowMs)
        ? act.sigDeadline
        : undefined;
    if (
      expiredDeadlineRaw &&
      !(decoded.kind === 'PERMIT2_BATCH' && act !== decoded)
    ) {
      const formattedPast = formatDeadline(expiredDeadlineRaw, 'en', nowMs);
      findings.push({
        id: 'PERMISSION_ALREADY_EXPIRED',
        severity: 'MEDIUM',
        title: `Permission or signature deadline has already passed (${formattedPast})`,
        explanation:
          'This payload specifies a timestamp in the past according to your system clock. Standard Permit, Permit2, and marketplace contracts reject expired signatures on-chain, though high-risk permissions remain flagged because local clocks can drift and custom contracts may ignore expiration.',
        source: 'local_decoder',
        details: {
          deadline: expiredDeadlineRaw,
          formattedDeadline: formattedPast,
        },
      });
    }
  }

  // 6. Optional on-chain RPC enrichment (explicitly logged)
  const { onChain, networkLog } = await fetchOnChainContext({
    rpcEnabled: Boolean(options.rpcEnrichmentEnabled),
    customRpcUrl: options.customRpcUrl,
    chainId: activeChainId,
    tokenAddress: primaryToken,
    targetContract: primaryTarget,
    owner,
    spender: primarySpender,
    fetchImpl: options.fetchImpl,
  });

  if (onChain.chainId === undefined && reputationChainId !== undefined) {
    onChain.chainId = reputationChainId;
  }

  // Pin verified local token metadata (strictly chain-scoped) so an untrusted/compromised custom RPC
  // cannot spoof decimals or symbol on locally verified contracts (e.g. spoofing Mainnet USDC decimals=36).
  const knownToken = lookupKnownContract(primaryToken ?? primaryTarget, reputationChainId);
  if (knownToken) {
    if (knownToken.symbol) {
      onChain.tokenSymbol = knownToken.symbol;
    }
    if (knownToken.decimals !== undefined) {
      onChain.tokenDecimals = knownToken.decimals;
    }
  }

  // Upgrade raw token unit strings in decoded.summary when decimals/symbol are known
  if (
    decoded.amountRaw &&
    !decoded.isUnlimited &&
    onChain.tokenDecimals !== undefined
  ) {
    const humanAmount = formatTokenAmount(
      decoded.amountRaw,
      onChain.tokenDecimals,
      onChain.tokenSymbol,
      false,
    );
    decoded.summary = decoded.summary
      .replace(`${decoded.amountRaw} raw token units`, humanAmount)
      .replace(`${decoded.amountRaw} raw units`, humanAmount);
  } else if (decoded.isUnlimited && onChain.tokenSymbol) {
    decoded.summary = decoded.summary
      .replace('UNLIMITED ERC-20', `UNLIMITED ${onChain.tokenSymbol}`)
      .replace('UNLIMITED token', `UNLIMITED ${onChain.tokenSymbol}`);
  }

  if (!options.rpcEnrichmentEnabled) {
    limitations.push(
      options.abiLookupEnabled
        ? 'On-chain RPC reads disabled: token metadata, existing allowance, EOA/contract checks, and EIP-1967 proxy resolution were not fetched via RPC (Sourcify/4byte ABI lookup enabled).'
        : 'Local-only mode active: on-chain token metadata, existing allowance, EOA/contract checks, and EIP-1967 proxy resolution were not fetched.',
    );
  } else {
    if (onChain.spenderIsContract === false) {
      findings.push({
        id: 'EOA_SPENDER_DETECTED',
        severity: 'HIGH',
        title: 'Spender is a regular wallet (EOA), not a smart contract',
        explanation: `Spender ${shortAddr(primarySpender)} has no deployed contract bytecode. Legitimate DeFi protocols almost always use audited smart contracts as spenders — approving an EOA is a major phishing signal.`,
        source: 'rpc_read',
        details: { spender: primarySpender ?? null },
      });
    }

    if (onChain.targetIsProxy) {
      if (onChain.proxyKind === 'EIP1967_BEACON') {
        findings.push({
          id: 'EIP1967_BEACON_PROXY',
          severity: 'MEDIUM',
          title: 'Target contract uses an upgradeable EIP-1967 Beacon proxy',
          explanation: `Beacon contract ${onChain.beaconAddress ?? 'unknown'} points to implementation ${onChain.proxyImplementation ?? 'unresolved'}. A beacon admin can upgrade logic for all connected proxies simultaneously.`,
          source: 'rpc_read',
          details: {
            beacon: onChain.beaconAddress ?? null,
            implementation: onChain.proxyImplementation ?? null,
          },
        });
      } else if (onChain.proxyKind === 'EIP1167_MINIMAL') {
        findings.push({
          id: 'EIP1167_MINIMAL_PROXY',
          severity: 'INFO',
          title: 'Target contract is an EIP-1167 minimal proxy clone',
          explanation: `Contract delegates calls to master implementation ${onChain.proxyImplementation}.`,
          source: 'rpc_read',
          details: { implementation: onChain.proxyImplementation ?? null },
        });
      } else if (onChain.proxyKind === 'OZ_LEGACY_PROXY') {
        findings.push({
          id: 'OZ_LEGACY_PROXY_CONTRACT',
          severity: 'MEDIUM',
          title: 'Target contract uses an upgradeable ZeppelinOS proxy',
          explanation: `Implementation contract resolves to ${onChain.proxyImplementation}. Proxy contracts can change behavior if their admin upgrades the implementation.`,
          source: 'rpc_read',
          details: { implementation: onChain.proxyImplementation ?? null },
        });
      } else if (onChain.proxyKind === 'CUSTOM_IMPL_PROXY') {
        findings.push({
          id: 'CUSTOM_IMPL_PROXY_CONTRACT',
          severity: 'MEDIUM',
          title: 'Target contract uses an upgradeable proxy',
          explanation: `Contract delegates execution to implementation ${onChain.proxyImplementation}. Proxy contracts can change behavior if upgraded by protocol governance or admin.`,
          source: 'rpc_read',
          details: { implementation: onChain.proxyImplementation ?? null },
        });
      } else {
        findings.push({
          id: 'EIP1967_PROXY_CONTRACT',
          severity: 'MEDIUM',
          title: 'Target contract uses an upgradeable EIP-1967 proxy',
          explanation: `Implementation contract resolves to ${onChain.proxyImplementation}. Proxy contracts can change behavior if their admin upgrades the implementation.`,
          source: 'rpc_read',
          details: { implementation: onChain.proxyImplementation ?? null },
        });
      }
    }
  }

  // 6b. Optional Sourcify v2 / 4byte ABI lookup when local decoding hit UNKNOWN_CALLDATA
  if (request.method === 'eth_sendTransaction' && decoded.kind === 'UNKNOWN_CALLDATA') {
    const tx = (request.params[0] ?? {}) as TxLike;
    const rawTxData = tx.data ?? tx.input;
    const abiOutcome = await lookupAbiAndDecode({
      abiLookupEnabled: Boolean(options.abiLookupEnabled),
      chainId: activeChainId,
      targetContract: primaryTarget,
      proxyImplementation: onChain.proxyImplementation,
      rawData: rawTxData,
      selector: decoded.selector,
      fetchImpl: options.fetchImpl,
      cache: options.abiCache,
      networkLog,
    });

    if (abiOutcome?.source === 'sourcify') {
      decoded = {
        ...decoded,
        kind: 'SOURCIFY_DECODED',
        functionName: abiOutcome.functionSignature,
        abiSource: abiOutcome.abiSource,
        contractName: abiOutcome.contractName,
        decodedArgs: abiOutcome.decodedArgs,
        summary: `Verified contract call: ${abiOutcome.functionSignature}`,
      };

      const opaqueIdx = findings.findIndex((f) => f.id === 'OPAQUE_CALLDATA');
      if (opaqueIdx !== -1) {
        findings.splice(opaqueIdx, 1);
      }

      findings.push({
        id: 'SOURCIFY_VERIFIED_DECODE',
        severity: 'INFO',
        title: `Contract ABI verified via Sourcify${abiOutcome.contractName ? ` (${abiOutcome.contractName})` : ''}`,
        explanation: `Decoded ${abiOutcome.functionSignature} from Sourcify v2 verified contract metadata.`,
        source: 'sourcify_abi',
        details: {
          functionSignature: abiOutcome.functionSignature,
          resolvedAddress: abiOutcome.resolvedAddress ?? null,
        },
      });

      findings.push({
        id: 'SOURCIFY_CUSTOM_FUNCTION_REVIEW',
        severity: 'MEDIUM',
        title: `Custom contract call (${abiOutcome.functionSignature.split('(')[0]}) requires review`,
        explanation:
          'Function name and parameters were verified via Sourcify, but custom smart contract logic can still transfer deposited assets or alter protocol permissions.',
        source: 'sourcify_abi',
      });
    } else if (abiOutcome?.source === 'fourbyte') {
      decoded = {
        ...decoded,
        functionName: `${abiOutcome.functionSignature} (unverified 4byte)`,
        abiSource: 'fourbyte_unverified',
        decodedArgs: abiOutcome.decodedArgs,
        summary: `Unverified 4-byte match: ${abiOutcome.functionSignature}`,
      };

      findings.push({
        id: 'FOURBYTE_UNVERIFIED_GUESS',
        severity: 'MEDIUM',
        title: `Unverified 4-byte selector match: ${abiOutcome.functionSignature}`,
        explanation: `Selector ${decoded.selector ?? ''} matched a public 4byte signature entry, NOT verified source code on Sourcify. Malicious contracts can spoof 4-byte function names via selector collisions.`,
        source: 'fourbyte_guess',
        details: { signature: abiOutcome.functionSignature },
      });
    }
  }

  const finalActions = flattenActions(decoded);

  // Upgrade CoW Swap summary when buyToken metadata is known locally on matching chain
  if (decoded.kind === 'COW_ORDER' && decoded.cowOrderDetails) {
    const knownBuy = lookupKnownContract(
      decoded.cowOrderDetails.buyToken,
      reputationChainId,
    );
    if (knownBuy?.decimals !== undefined) {
      const humanBuy = formatTokenAmount(
        decoded.cowOrderDetails.buyAmountRaw,
        knownBuy.decimals,
        knownBuy.symbol,
        false,
      );
      decoded.summary = decoded.summary.replace(
        `${decoded.cowOrderDetails.buyAmountRaw} raw units of ${shortAddr(decoded.cowOrderDetails.buyToken)}`,
        humanBuy,
      );
    }
    if (onChain.tokenSymbol) {
      decoded.summary = decoded.summary.replace(
        ` of ${shortAddr(decoded.cowOrderDetails.sellToken)}`,
        '',
      );
    }
  }

  // Flag contract calls that ALSO attach native currency (e.g. Lido staking vs SecurityUpdate() ETH drainer)
  for (const act of finalActions) {
    if (act.kind !== 'NATIVE_TRANSFER' && act.nativeValueRaw) {
      let val = 0n;
      try {
        val = BigInt(act.nativeValueRaw);
      } catch {
        val = 0n;
      }
      if (val > 0n) {
        const ethHuman = formatTokenAmount(act.nativeValueRaw, 18, nativeSymbol, false);
        if (act.kind === 'UNKNOWN_CALLDATA') {
          findings.push({
            id: 'OPAQUE_CALLDATA_WITH_VALUE',
            severity: 'HIGH',
            title: `Unverified contract call also transfers ${ethHuman}`,
            explanation: `This call invokes unrecognized selector ${act.selector ?? '(unknown)'} AND sends ${ethHuman} from your wallet. Phishing drainers frequently disguise ${nativeSymbol} theft behind fake Claim() or SecurityUpdate() functions.`,
            source: 'local_decoder',
            details: {
              ethAmount: ethHuman,
              selector: act.selector ?? null,
            },
          });
        } else {
          findings.push({
            id: 'PAYABLE_CONTRACT_VALUE',
            severity: 'MEDIUM',
            title: `Contract call attaches ${ethHuman} native value`,
            explanation: `Alongside executing contract logic, this transaction transfers ${ethHuman} from your wallet to ${shortAddr(act.targetContract)}.`,
            source: 'local_decoder',
            details: {
              ethAmount: ethHuman,
              target: act.targetContract ?? null,
            },
          });
          if (act === decoded && decoded.kind === 'SOURCIFY_DECODED') {
            decoded = {
              ...decoded,
              summary: `${decoded.summary} (sending ${ethHuman})`,
            };
          }
        }
      }
    }
  }

  if (decoded.kind === 'TYPED_DATA_GENERIC' || decoded.kind === 'UNKNOWN_CALLDATA') {
    limitations.push(
      'Payload schema or ABI was unrecognized; risk assessment is partial and marked UNANALYZED.',
    );
  }

  // 7. Determine honest Verdict (never claims "Safe")
  const hasCritical = findings.some((f) => f.severity === 'CRITICAL');
  const hasHigh = findings.some((f) => f.severity === 'HIGH');
  const hasMedium = findings.some((f) => f.severity === 'MEDIUM');
  const isUnanalyzed =
    decoded.kind === 'UNKNOWN_CALLDATA' ||
    decoded.kind === 'TYPED_DATA_GENERIC' ||
    finalActions.some((a) => a.kind === 'UNKNOWN_CALLDATA');

  let verdict: Verdict;
  let headline: string;

  if (
    findings.some(
      (f) => f.id === 'KNOWN_MALICIOUS_ORIGIN' || f.id === 'KNOWN_MALICIOUS_ADDRESS',
    )
  ) {
    verdict = 'KNOWN_MALICIOUS';
    headline = 'Matched known malicious indicator in local threat intelligence';
  } else if (hasCritical || hasHigh) {
    verdict = 'HIGH_RISK';
    headline = decoded.summary;
  } else if (isUnanalyzed) {
    verdict = 'UNANALYZED';
    headline = 'Unrecognized contract call or signature — cannot verify intent';
  } else if (hasMedium) {
    verdict = 'REVIEW_NEEDED';
    headline = decoded.summary;
  } else {
    verdict = 'UNDERSTOOD';
    headline = `${decoded.summary} (no known risk flags matched)`;
  }

  const sortedFindings = sortFindingsBySeverity(findings);

  return {
    policyMode: options.enforceSepoliaOnly
      ? 'sepolia_closed_beta'
      : options.mainnetPolicy
        ? 'mainnet'
        : 'dev',
    request,
    verdict,
    headline,
    decoded,
    findings: sortedFindings,
    limitations,
    onChain,
    gasEstimate,
    networkLog,
    reputationVersion: getReputationVersion(),
  };
}
