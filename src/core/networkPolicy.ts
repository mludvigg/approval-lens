import { extractHostname } from './reputation';
import { getSupportedNetwork } from './networks';
import type { DecodedAction, InspectionRequest, RiskFinding } from './types';
import { extractTypedDataPayload } from './decoders/typedData';

export const SEPOLIA_POLICY: RiskFinding = {
  id: 'CLOSED_BETA_SEPOLIA_ONLY_POLICY',
  severity: 'CRITICAL',
  source: 'browser_context',
  title: 'Outside the Sepolia beta',
  explanation: 'Blocked. The wallet and request must be verifiably scoped to Sepolia. Other networks and signatures without a network binding are unsupported. This restriction covers only requests intercepted by Approval Lens.',
};

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function sepolia(id: unknown): boolean {
  return id === 11155111 || id === '11155111' ||
    (typeof id === 'string' && /^0x0*aa36a7$/i.test(id));
}

function validList(items: unknown): boolean {
  return Array.isArray(items) && items.length > 0 &&
    items.every(item => record(item) && sepolia(item.chainId));
}

function scopedTransaction(tx: unknown): boolean {
  if (!record(tx) || ('chainId' in tx && !sepolia(tx.chainId))) return false;
  const lists = [tx.authorizationList, tx.authorizations];
  if (record(tx.capabilities)) lists.push(tx.capabilities.authorizationList);
  const provided = lists.filter(list => list !== undefined);
  if (Number(tx.type) === 4 && !provided.length) return false;
  return provided.every(validList);
}

// Check original fields before decoding, truncation, optional reads or cache lookups.
export function withinSepoliaPolicy({ chainIdHex, method, params }: InspectionRequest): boolean {
  if (typeof chainIdHex !== 'string' || !/^0x0*aa36a7$/i.test(chainIdHex)) return false;
  const [first] = params;
  switch (method) {
    case 'eth_sendTransaction':
      return params.length === 1 && scopedTransaction(first);
    case 'wallet_sendCalls':
      return params.length === 1 && record(first) && sepolia(first.chainId) &&
        scopedTransaction(first) && Array.isArray(first.calls) && first.calls.length > 0 &&
        first.calls.every(scopedTransaction);
    case 'eth_signAuthorization':
    case 'wallet_signAuthorization':
      if (params.length !== 1) return false;
      if (Array.isArray(first)) return validList(first);
      return record(first) && scopedTransaction(first) &&
        (sepolia(first.chainId) || validList(first.authorizationList));
    case 'eth_signTypedData':
    case 'eth_signTypedData_v3':
    case 'eth_signTypedData_v4': {
      const typed = extractTypedDataPayload(params);
      const fields = typed?.types?.EIP712Domain;
      return params.length === 2 && params.some(p => typeof p === 'string' && /^0x[\da-f]{40}$/i.test(p)) &&
        sepolia(typed?.domain?.chainId) && Array.isArray(fields) &&
        fields.some(field => record(field) && field.name === 'chainId' && field.type === 'uint256');
    }
    default:
      // A selected chain alone cannot bind a raw digest or personal message.
      return false;
  }
}

const VALUE_BEARING_TYPED_KINDS = new Set([
  'EIP2612_PERMIT',
  'PERMIT2_SINGLE',
  'PERMIT2_BATCH',
  'PERMIT2_TRANSFER_FROM',
  'SEAPORT_ORDER',
  'BLUR_ORDER',
  'COW_ORDER',
]);

/**
 * Evaluates Mainnet & L2 security policies without blocking valid real-world protocols or SIWE logins.
 */
export function evaluateMainnetPolicy(params: {
  request: InspectionRequest;
  decoded: DecodedAction;
  activeChainId?: number;
  explicitTxChainId?: number;
  domainChainId?: number;
}): RiskFinding[] {
  const findings: RiskFinding[] = [];
  const { request, decoded, activeChainId, explicitTxChainId, domainChainId } = params;

  if (activeChainId !== undefined && !getSupportedNetwork(activeChainId)) {
    findings.push({
      id: 'UNVERIFIED_NETWORK',
      severity: 'MEDIUM',
      title: `Unlisted or experimental network (Chain ${activeChainId})`,
      explanation: `Chain ${activeChainId} is outside Approval Lens's verified Mainnet/L2 registry (Ethereum, Base, Arbitrum, OP Mainnet, Polygon, Sepolia). Local contract reputation and default RPC enrichment are unavailable for this network.`,
      source: 'browser_context',
      details: { activeChainId },
    });
  }

  if (
    explicitTxChainId !== undefined &&
    activeChainId !== undefined &&
    explicitTxChainId !== activeChainId
  ) {
    findings.push({
      id: 'TX_CHAIN_MISMATCH',
      severity: 'HIGH',
      title: 'Transaction chain ID does not match active wallet network',
      explanation: `Your wallet is connected to chain ${activeChainId}, but the transaction specifies chainId ${explicitTxChainId}.`,
      source: 'local_decoder',
      details: { activeChainId, txChainId: explicitTxChainId },
    });
  }

  if (
    VALUE_BEARING_TYPED_KINDS.has(decoded.kind) &&
    domainChainId === undefined &&
    request.method.startsWith('eth_signTypedData')
  ) {
    findings.push({
      id: 'EIP712_MISSING_CHAIN_ID',
      severity: 'HIGH',
      title: 'Off-chain permission signature omits domain chainId',
      explanation:
        'This EIP-712 token/order signature specifies no domain.chainId binding. Depending on the verifying contract, a signature without chainId can risk replay across forks or chains.',
      source: 'local_decoder',
    });
  }

  if (decoded.kind === 'PERSONAL_SIGN' && decoded.siweDetails?.domain) {
    const originHost = extractHostname(request.origin);
    const siweHost = decoded.siweDetails.domain.split(':')[0].toLowerCase();
    if (originHost && siweHost && originHost !== siweHost) {
      findings.push({
        id: 'SIWE_DOMAIN_MISMATCH',
        severity: 'HIGH',
        title: `Sign-In domain mismatch (${decoded.siweDetails.domain} vs. ${originHost})`,
        explanation: `Website ${originHost} asked you to sign a Sign-In with Ethereum (EIP-4361) login claiming to be ${decoded.siweDetails.domain}. Signing login challenges for another domain allows session hijacking.`,
        source: 'browser_context',
        details: {
          originHost,
          siweDomain: decoded.siweDetails.domain,
        },
      });
    }
  }

  return findings;
}
