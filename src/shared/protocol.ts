import type { InterceptedMethod, Locale, ThemePreference, UserDecision } from '../core/types';

declare const __SEPOLIA_BETA__: boolean;
declare const __MAINNET_RELEASE__: boolean;
declare const __BUILD_ID__: string;
export const RESTRICTED_BETA = typeof __SEPOLIA_BETA__ !== 'undefined' && __SEPOLIA_BETA__;
export const MAINNET_RELEASE =
  typeof __MAINNET_RELEASE__ !== 'undefined' && __MAINNET_RELEASE__;
export const BUILD_ID = typeof __BUILD_ID__ !== 'undefined' ? __BUILD_ID__ : 'dev';
export const INSPECTION_TTL_MS = 5 * 60 * 1000;
export const CHANNEL = 'APPROVAL_LENS_V1';
export const BRIDGE_BOOT_ATTR = 'data-al-bridge-boot';
export const BRIDGE_INIT_TYPE = 'APPROVAL_LENS_PORT_INIT_V1';
export const MAX_IPC_PAYLOAD_CHARS = 300_000;

export const INTERCEPTED_METHODS: ReadonlySet<string> = new Set<InterceptedMethod>([
  'eth_sendTransaction',
  'wallet_sendCalls',
  'wallet_signAuthorization',
  'eth_signAuthorization',
  'eth_signTypedData_v4',
  'eth_signTypedData_v3',
  'eth_signTypedData',
  'personal_sign',
  'eth_sign',
]);

export function isInterceptedMethod(method: unknown): method is InterceptedMethod {
  return typeof method === 'string' && INTERCEPTED_METHODS.has(method);
}

export interface InpageInspectMessage {
  channel: typeof CHANNEL;
  direction: 'TO_CONTENT';
  type: 'INSPECT_REQUEST';
  expiresAt: number;
  requestId: string;
  method: InterceptedMethod;
  params: unknown[];
  payloadHash: string;
  walletName?: string;
  chainIdHex?: string;
  account?: string;
}

export interface InpageCancelMessage {
  channel: typeof CHANNEL;
  direction: 'TO_CONTENT';
  type: 'CANCEL_INSPECTION';
  requestId: string;
}

export interface ContentDecisionMessage {
  channel: typeof CHANNEL;
  direction: 'TO_INPAGE';
  type: 'INSPECT_DECISION';
  requestId: string;
  decision: UserDecision;
  payloadHash?: string;
  reason?: string;
}

export type BackgroundMessage =
  | { type: 'CANCEL_INSPECTION'; requestId: string }
  | { type: 'ACKNOWLEDGE_BETA'; requestId?: string }
  | {
      type: 'INSPECT_REQUEST';
      expiresAt: number;
      requestId: string;
      method: InterceptedMethod;
      params: unknown[];
      payloadHash: string;
      walletName?: string;
      chainIdHex?: string;
      account?: string;
    }
  | {
      type: 'GET_PENDING_INSPECTION';
      requestId: string;
    }
  | {
      type: 'AWAIT_PENDING_DECISION';
      requestId: string;
    }
  | {
      type: 'SUBMIT_DECISION';
      requestId: string;
      decision: UserDecision;
    }
  | {
      type: 'FOCUS_REVIEW';
      requestId: string;
    }
  | {
      type: 'GET_STATE';
    }
  | {
      type: 'UPDATE_SETTINGS';
      settings: {
        enabled?: boolean;
        rpcEnrichmentEnabled?: boolean;
        abiLookupEnabled?: boolean;
        customRpcUrl?: string;
        locale?: Locale;
        theme?: ThemePreference;
        mainnetOnboardingCompleted?: boolean;
      };
    }
  | {
      type: 'CLEAR_HISTORY';
    };

/**
 * Deterministic canonical JSON stringify (sorted object keys) for TOCTOU hashing.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    '{' +
    keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k]))
      .join(',') +
    '}'
  );
}

export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
  } else {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return Object.freeze(value);
}

export function safeClone<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return JSON.parse(JSON.stringify(value)) as T;
  }
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hashRpcPayload(method: string, params: unknown[]): Promise<string> {
  return sha256Hex(canonicalJson({ method, params }));
}

// MV3 messaging uses JSON. Reject values that would change shape on the bridge.
function assertJson(value: unknown, seen = new WeakSet<object>()): void {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))) return;
  if (!value || typeof value !== 'object' || seen.has(value)) throw new TypeError('Invalid RPC data');
  seen.add(value);
  if (Array.isArray(value)) {
    if (Object.keys(value).length !== value.length) throw new TypeError('Invalid RPC array');
    for (const item of value) assertJson(item, seen);
  } else {
    if (Object.getPrototypeOf(value) !== Object.prototype) throw new TypeError('Invalid RPC object');
    for (const item of Object.values(value)) assertJson(item, seen);
  }
  seen.delete(value);
}

const cloneRpc = globalThis.structuredClone.bind(globalThis);

export function snapshotRpc(input: {method: string; params?: unknown; id?: unknown; jsonrpc?: unknown}) {
  const {method, params, id, jsonrpc} = input;
  if (typeof method !== 'string' || !method ||
      (id != null && typeof id !== 'string' && !Number.isFinite(id)) ||
      (jsonrpc !== undefined && typeof jsonrpc !== 'string')) throw new TypeError('Invalid RPC envelope');
  const snapshot = cloneRpc({
    method, params: Array.isArray(params) ? params : params == null ? [] : [params],
    ...(id !== undefined ? {id} : {}), ...(jsonrpc !== undefined ? {jsonrpc} : {}),
  });
  assertJson(snapshot);
  return deepFreeze(snapshot);
}
