import type { InterceptedMethod } from '../core/types';
import { isInterceptedMethod, safeClone } from '../shared/protocol';

export interface InterceptedMultichainRpc {
  kind: 'INTERCEPT';
  rpcId: unknown;
  isInvokeMethod: boolean;
  wasInvokeArrayParams: boolean;
  scope?: string;
  method: InterceptedMethod;
  normalizedParams: unknown[];
  explicitChainIdHex?: string;
  explicitAccount?: string;
}

export type ExtractedMultichainRpc =
  | { kind: 'PASSTHROUGH' }
  | { kind: 'BATCH_BLOCK'; rpcId?: unknown }
  | InterceptedMultichainRpc;

const safeIsArray = Array.isArray;

export function normalizeRpcParams(params: unknown): unknown[] {
  if (safeIsArray(params)) return params;
  if (params === undefined || params === null) return [];
  return [params];
}

export function parseCaip2Eip155ChainIdHex(scope: unknown): string | undefined {
  if (typeof scope !== 'string') return undefined;
  const match = /^eip155:(\d+)$/.exec(scope.trim());
  if (!match) return undefined;
  try {
    const id = BigInt(match[1]);
    if (id <= 0n) return undefined;
    return `0x${id.toString(16)}`;
  } catch {
    return undefined;
  }
}

export function normalizeHexChainId(raw: unknown): string | undefined {
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw > 0) {
    return `0x${raw.toString(16)}`;
  }
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (/^0x[0-9a-f]+$/i.test(trimmed)) {
    try {
      const n = BigInt(trimmed);
      return n > 0n ? `0x${n.toString(16)}` : undefined;
    } catch {
      return undefined;
    }
  }
  if (/^\d+$/.test(trimmed)) {
    try {
      const n = BigInt(trimmed);
      return n > 0n ? `0x${n.toString(16)}` : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export function extractExplicitChainIdHex(
  method: InterceptedMethod,
  normalizedParams: unknown[],
): string | undefined {
  if (method === 'eth_sendTransaction' || method === 'wallet_sendCalls') {
    const first = normalizedParams[0] as { chainId?: unknown } | undefined;
    if (first && typeof first === 'object') {
      return normalizeHexChainId(first.chainId);
    }
    return undefined;
  }

  if (
    method === 'eth_signTypedData_v4' ||
    method === 'eth_signTypedData_v3' ||
    method === 'eth_signTypedData'
  ) {
    const rawTyped = normalizedParams[1];
    let parsed: { domain?: { chainId?: unknown } } | null = null;
    if (typeof rawTyped === 'string') {
      try {
        parsed = JSON.parse(rawTyped) as { domain?: { chainId?: unknown } };
      } catch {
        parsed = null;
      }
    } else if (rawTyped && typeof rawTyped === 'object') {
      parsed = rawTyped as { domain?: { chainId?: unknown } };
    }
    if (parsed?.domain && typeof parsed.domain === 'object') {
      return normalizeHexChainId(parsed.domain.chainId);
    }
  }

  return undefined;
}

export function extractExplicitAccount(
  method: InterceptedMethod,
  normalizedParams: unknown[],
): string | undefined {
  let candidate: unknown;
  if (method === 'eth_sendTransaction' || method === 'wallet_sendCalls') {
    const first = normalizedParams[0] as { from?: unknown } | undefined;
    candidate = first?.from;
  } else if (
    method === 'eth_signTypedData_v4' ||
    method === 'eth_signTypedData_v3' ||
    method === 'eth_signTypedData' ||
    method === 'eth_sign'
  ) {
    candidate = normalizedParams[0];
  } else if (method === 'personal_sign') {
    candidate = normalizedParams[1];
  }

  if (typeof candidate === 'string' && /^0x[0-9a-fA-F]{40}$/.test(candidate)) {
    return candidate.toLowerCase();
  }
  return undefined;
}

function batchContainsInterceptedOrInvalidCall(batch: unknown[], depth: number): boolean {
  if (batch.length === 0) return false;
  for (let i = 0; i < batch.length; i += 1) {
    const item = batch[i];
    if (!item || typeof item !== 'object') {
      return true;
    }
    const extracted = extractInterceptableRpc(item, depth + 1);
    if (extracted.kind !== 'PASSTHROUGH') {
      return true;
    }
  }
  return false;
}

/**
 * Extracts intercepted EVM signing/transaction RPC payloads from direct JSON-RPC calls,
 * JSON-RPC batches, or CAIP-27 `wallet_invokeMethod` envelopes used by MetaMask SDK / Connect.
 */
export function extractInterceptableRpc(rpcPayload: unknown, depth = 0): ExtractedMultichainRpc {
  if (depth > 3 || !rpcPayload || typeof rpcPayload !== 'object') {
    return { kind: 'PASSTHROUGH' };
  }

  if (safeIsArray(rpcPayload)) {
    if (batchContainsInterceptedOrInvalidCall(rpcPayload, depth)) {
      return { kind: 'BATCH_BLOCK' };
    }
    return { kind: 'PASSTHROUGH' };
  }

  const obj = rpcPayload as { id?: unknown; method?: unknown; params?: unknown };
  if (typeof obj.method !== 'string') {
    return { kind: 'PASSTHROUGH' };
  }

  if (isInterceptedMethod(obj.method)) {
    const normalizedParams = normalizeRpcParams(obj.params);
    return {
      kind: 'INTERCEPT',
      rpcId: obj.id,
      isInvokeMethod: false,
      wasInvokeArrayParams: false,
      method: obj.method,
      normalizedParams,
      explicitChainIdHex: extractExplicitChainIdHex(obj.method, normalizedParams),
      explicitAccount: extractExplicitAccount(obj.method, normalizedParams),
    };
  }

  if (obj.method === 'wallet_invokeMethod') {
    const wasArrayParams = safeIsArray(obj.params);
    const invokeParam = (wasArrayParams ? (obj.params as unknown[])[0] : obj.params) as
      | { scope?: unknown; request?: unknown }
      | undefined;
    if (!invokeParam || typeof invokeParam !== 'object') {
      return { kind: 'PASSTHROUGH' };
    }

    const innerRequest = invokeParam.request;
    if (safeIsArray(innerRequest)) {
      if (batchContainsInterceptedOrInvalidCall(innerRequest, depth + 1)) {
        return { kind: 'BATCH_BLOCK', rpcId: obj.id };
      }
      return { kind: 'PASSTHROUGH' };
    }

    if (!innerRequest || typeof innerRequest !== 'object') {
      return { kind: 'PASSTHROUGH' };
    }

    const innerObj = innerRequest as { method?: unknown; params?: unknown };
    if (innerObj.method === 'wallet_invokeMethod') {
      const nested = extractInterceptableRpc(innerObj, depth + 1);
      if (nested.kind === 'BATCH_BLOCK') {
        return { kind: 'BATCH_BLOCK', rpcId: obj.id };
      }
      if (nested.kind === 'INTERCEPT') {
        return {
          ...nested,
          rpcId: obj.id,
          isInvokeMethod: true,
          scope: typeof invokeParam.scope === 'string' ? invokeParam.scope : nested.scope,
          explicitChainIdHex:
            parseCaip2Eip155ChainIdHex(invokeParam.scope) ?? nested.explicitChainIdHex,
        };
      }
      return { kind: 'PASSTHROUGH' };
    }

    if (!isInterceptedMethod(innerObj.method)) {
      return { kind: 'PASSTHROUGH' };
    }

    const scope = typeof invokeParam.scope === 'string' ? invokeParam.scope : undefined;
    const scopeChainIdHex = parseCaip2Eip155ChainIdHex(scope);
    const normalizedParams = normalizeRpcParams(innerObj.params);

    return {
      kind: 'INTERCEPT',
      rpcId: obj.id,
      isInvokeMethod: true,
      wasInvokeArrayParams: wasArrayParams,
      scope,
      method: innerObj.method,
      normalizedParams,
      explicitChainIdHex:
        scopeChainIdHex ?? extractExplicitChainIdHex(innerObj.method, normalizedParams),
      explicitAccount: extractExplicitAccount(innerObj.method, normalizedParams),
    };
  }

  return { kind: 'PASSTHROUGH' };
}

/**
 * Rebuilds a cloned outer RPC payload replacing ONLY the inspected parameters with
 * the user-approved frozen snapshot to preserve TOCTOU integrity.
 */
export function buildApprovedRpcPayload(
  clonedRpc: Record<string, unknown>,
  extracted: InterceptedMultichainRpc,
  frozenParams: unknown[],
): Record<string, unknown> {
  const approvedParams = safeClone(frozenParams);
  if (!extracted.isInvokeMethod) {
    return {
      ...clonedRpc,
      params: approvedParams,
    };
  }

  const rawParams = clonedRpc.params;
  if (extracted.wasInvokeArrayParams && safeIsArray(rawParams)) {
    const first = (rawParams[0] ?? {}) as Record<string, unknown>;
    const req = (first.request ?? {}) as Record<string, unknown>;
    return {
      ...clonedRpc,
      params: [
        {
          ...first,
          request: {
            ...req,
            params: approvedParams,
          },
        },
        ...rawParams.slice(1),
      ],
    };
  }

  const invokeObj = (rawParams ?? {}) as Record<string, unknown>;
  const req = (invokeObj.request ?? {}) as Record<string, unknown>;
  return {
    ...clonedRpc,
    params: {
      ...invokeObj,
      request: {
        ...req,
        params: approvedParams,
      },
    },
  };
}

/**
 * Passively tracks CAIP-25 `sessionScopes` accounts per scope from
 * `wallet_getSession` / `wallet_createSession` / `wallet_sessionChanged` messages.
 */
export function extractSessionScopesFromRpcMessage(
  rpcMsg: unknown,
  scopeMap: Map<string, string>,
): boolean {
  if (!rpcMsg || typeof rpcMsg !== 'object') return false;
  const obj = rpcMsg as {
    method?: unknown;
    result?: { sessionScopes?: unknown };
    params?: { sessionScopes?: unknown };
  };

  let scopesObj: Record<string, unknown> | undefined;
  if (obj.result && typeof obj.result === 'object' && obj.result.sessionScopes) {
    if (typeof obj.result.sessionScopes === 'object' && !safeIsArray(obj.result.sessionScopes)) {
      scopesObj = obj.result.sessionScopes as Record<string, unknown>;
    }
  } else if (
    obj.method === 'wallet_sessionChanged' &&
    obj.params &&
    typeof obj.params === 'object' &&
    obj.params.sessionScopes &&
    typeof obj.params.sessionScopes === 'object' &&
    !safeIsArray(obj.params.sessionScopes)
  ) {
    scopesObj = obj.params.sessionScopes as Record<string, unknown>;
  }

  if (!scopesObj) return false;

  const entries = Object.entries(scopesObj);
  scopeMap.clear();
  for (let i = 0; i < entries.length; i += 1) {
    const [scopeKey, val] = entries[i];
    if (!val || typeof val !== 'object') continue;
    const accounts = (val as { accounts?: unknown }).accounts;
    if (!safeIsArray(accounts)) continue;
    for (let j = 0; j < accounts.length; j += 1) {
      const acct = accounts[j];
      if (typeof acct !== 'string') continue;
      const match = /:(0x[0-9a-fA-F]{40})$/.exec(acct.trim());
      if (match) {
        scopeMap.set(scopeKey, match[1].toLowerCase());
        break;
      }
    }
  }

  return true;
}

export function resolveSessionAccount(
  scopeMap: Map<string, string>,
  scope?: string,
  chainIdHex?: string,
): string | undefined {
  if (scope && scopeMap.has(scope)) {
    return scopeMap.get(scope);
  }
  if (chainIdHex) {
    try {
      const caipScope = `eip155:${BigInt(chainIdHex).toString(10)}`;
      if (scopeMap.has(caipScope)) {
        return scopeMap.get(caipScope);
      }
    } catch {
      // Ignore invalid chainIdHex
    }
  }
  if (scopeMap.has('wallet:eip155')) {
    return scopeMap.get('wallet:eip155');
  }
  for (const [key, addr] of scopeMap.entries()) {
    if (key.startsWith('eip155:')) {
      return addr;
    }
  }
  return undefined;
}
