import type { InspectionRequest, RiskFinding } from './types';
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
