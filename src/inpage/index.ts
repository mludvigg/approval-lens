import {
  CHANNEL,
  deepFreeze,
  hashRpcPayload,
  isInterceptedMethod,
  safeClone,
  type ContentDecisionMessage,
  type InpageInspectMessage,
} from '../shared/protocol';
import type { InterceptedMethod, UserDecision } from '../core/types';

interface EIP1193Provider {
  request: (args: { method: string; params?: unknown[] | object }) => Promise<unknown>;
  send?: (...args: unknown[]) => unknown;
  sendAsync?: (
    payload: { method: string; params?: unknown[] },
    cb: (err: unknown, response?: unknown) => void,
  ) => void;
  chainId?: string;
  isMetaMask?: boolean;
  isRabby?: boolean;
  providers?: EIP1193Provider[];
  [key: string]: unknown;
}

interface PendingResolver {
  resolve: (decision: { decision: UserDecision; reason?: string }) => void;
  timer: ReturnType<typeof setTimeout>;
}

const REQUEST_TIMEOUT_MS = 5 * 60 * 1000;
const pendingRequests = new Map<string, PendingResolver>();
const wrappedProviders = new WeakMap<EIP1193Provider, EIP1193Provider>();
const wrappedEventMarker = new WeakSet<Event>();

function generateRequestId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function createBlockedError(reason?: string): Error & { code: number } {
  const err = new Error(reason || 'Transaction blocked by Approval Lens.') as Error & { code: number };
  err.code = 4001; // EIP-1193 User Rejected Request
  return err;
}

function detectWalletName(provider: EIP1193Provider, explicitName?: string): string {
  if (explicitName) return explicitName;
  if (provider.isRabby) return 'Rabby Wallet';
  if (provider.isMetaMask) return 'MetaMask';
  return 'EIP-1193 Wallet';
}

function normalizeParams(params: unknown): unknown[] {
  if (Array.isArray(params)) return params;
  if (params === undefined || params === null) return [];
  return [params];
}

// Listen for decisions relayed from the ISOLATED content script
window.addEventListener('message', (event: MessageEvent) => {
  if (event.source !== window) return;
  const data = event.data as Partial<ContentDecisionMessage> | null;
  if (
    !data ||
    data.channel !== CHANNEL ||
    data.direction !== 'TO_INPAGE' ||
    data.type !== 'INSPECT_DECISION' ||
    typeof data.requestId !== 'string'
  ) {
    return;
  }

  const pending = pendingRequests.get(data.requestId);
  if (!pending) return;

  clearTimeout(pending.timer);
  pendingRequests.delete(data.requestId);
  pending.resolve({
    decision: data.decision === 'ALLOW' ? 'ALLOW' : 'BLOCK',
    reason: typeof data.reason === 'string' ? data.reason : undefined,
  });
});

async function requestInspection(
  method: InterceptedMethod,
  frozenParams: unknown[],
  walletName: string,
  chainIdHex?: string,
): Promise<{ decision: UserDecision; reason?: string }> {
  const requestId = generateRequestId();
  const payloadHash = await hashRpcPayload(method, frozenParams);

  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pendingRequests.delete(requestId);
      resolve({ decision: 'BLOCK', reason: 'Approval Lens inspection timed out (fail-closed).' });
    }, REQUEST_TIMEOUT_MS);

    pendingRequests.set(requestId, { resolve, timer });

    const message: InpageInspectMessage = {
      channel: CHANNEL,
      direction: 'TO_CONTENT',
      type: 'INSPECT_REQUEST',
      requestId,
      method,
      params: frozenParams,
      payloadHash,
      walletName,
      chainIdHex,
    };

    const targetOrigin =
      window.location.origin && window.location.origin !== 'null'
        ? window.location.origin
        : '*';
    window.postMessage(message, targetOrigin);
  });
}

async function resolveChainId(provider: EIP1193Provider): Promise<string | undefined> {
  if (typeof provider.chainId === 'string' && provider.chainId.startsWith('0x')) {
    return provider.chainId;
  }
  try {
    const cid = await provider.request({ method: 'eth_chainId' });
    if (typeof cid === 'string') return cid;
  } catch {
    // Non-fatal
  }
  return undefined;
}

function wrapProvider(provider: EIP1193Provider, explicitWalletName?: string): EIP1193Provider {
  if (!provider || (typeof provider !== 'object' && typeof provider !== 'function')) {
    return provider;
  }
  const existing = wrappedProviders.get(provider);
  if (existing) return existing;

  const walletName = detectWalletName(provider, explicitWalletName);

  const proxy = new Proxy(provider, {
    get(target, prop, receiver) {
      if (prop === 'request') {
        return async (args: { method: string; params?: unknown[] | object }) => {
          if (!args || !isInterceptedMethod(args.method)) {
            return target.request(args);
          }

          // TOCTOU mitigation: deep-clone & freeze params BEFORE inspection
          const frozenParams = deepFreeze(safeClone(normalizeParams(args.params)));
          const chainIdHex = await resolveChainId(target);

          const outcome = await requestInspection(
            args.method,
            frozenParams,
            walletName,
            chainIdHex,
          );

          if (outcome.decision !== 'ALLOW') {
            throw createBlockedError(outcome.reason);
          }

          // Forward the exact frozen snapshot the user reviewed
          return target.request({
            method: args.method,
            params: safeClone(frozenParams),
          });
        };
      }

      if (prop === 'sendAsync' && typeof target.sendAsync === 'function') {
        return (
          payload: { method: string; params?: unknown[] },
          cb: (err: unknown, response?: unknown) => void,
        ) => {
          if (!payload || !isInterceptedMethod(payload.method)) {
            return target.sendAsync!(payload, cb);
          }

          const frozenParams = deepFreeze(safeClone(normalizeParams(payload.params)));
          void resolveChainId(target).then((chainIdHex) =>
            requestInspection(
              payload.method as InterceptedMethod,
              frozenParams,
              walletName,
              chainIdHex,
            ).then((outcome) => {
              if (outcome.decision !== 'ALLOW') {
                cb(createBlockedError(outcome.reason));
                return;
              }
              target.sendAsync!(
                { ...payload, params: safeClone(frozenParams) },
                cb,
              );
            }),
          );
        };
      }

      if (prop === 'send' && typeof target.send === 'function') {
        return (...sendArgs: unknown[]) => {
          // Form 1: provider.send(method: string, params?: unknown[]) -> Promise
          if (typeof sendArgs[0] === 'string') {
            const method = sendArgs[0];
            const params = Array.isArray(sendArgs[1]) ? sendArgs[1] : [];
            if (isInterceptedMethod(method)) {
              return (proxy.request as EIP1193Provider['request'])({ method, params });
            }
            return target.send!(...sendArgs);
          }
          // Form 2: provider.send(payload, callback)
          const payload = sendArgs[0] as { method?: string; params?: unknown[] } | undefined;
          const cb = sendArgs[1] as ((err: unknown, response?: unknown) => void) | undefined;
          if (payload && isInterceptedMethod(payload.method) && typeof cb === 'function') {
            if (typeof proxy.sendAsync === 'function') {
              return proxy.sendAsync(
                { method: payload.method, params: payload.params },
                cb,
              );
            }
            void (proxy.request as EIP1193Provider['request'])({
              method: payload.method,
              params: payload.params,
            }).then(
              (result) => cb(null, { id: (payload as { id?: unknown }).id, jsonrpc: '2.0', result }),
              (error) => cb(error),
            );
            return undefined;
          }
          return target.send!(...sendArgs);
        };
      }

      if (prop === 'providers' && Array.isArray(target.providers)) {
        return target.providers.map((sub) => wrapProvider(sub));
      }

      const value = Reflect.get(target, prop, receiver);
      if (typeof value === 'function') {
        return value.bind(target);
      }
      return value;
    },
  });

  wrappedProviders.set(provider, proxy);
  wrappedProviders.set(proxy, proxy);
  return proxy;
}

// 1. Hook EIP-6963 multi-wallet announcements (MetaMask, Rabby, etc.)
let announceDispatchDepth = 0;

function createWrappedAnnounceEvent(event: CustomEvent): CustomEvent | null {
  if (
    announceDispatchDepth > 4 ||
    wrappedEventMarker.has(event) ||
    !event.detail ||
    typeof event.detail !== 'object' ||
    !('provider' in event.detail)
  ) {
    return null;
  }
  const detail = event.detail as { info?: { name?: string }; provider: EIP1193Provider };
  if (!detail.provider || (typeof detail.provider !== 'object' && typeof detail.provider !== 'function')) {
    return null;
  }
  const wrapped = wrapProvider(detail.provider, detail.info?.name);
  // Prevent infinite recursion when dApp wallet bridges (e.g. CoW Swap / Reown AppKit)
  // re-dispatch a fresh CustomEvent('eip6963:announceProvider') carrying our already-wrapped provider.
  if (detail.provider === wrapped) {
    wrappedEventMarker.add(event);
    return null;
  }
  const wrappedEvent = new CustomEvent('eip6963:announceProvider', {
    detail: Object.freeze({
      ...detail,
      provider: wrapped,
    }),
  });
  wrappedEventMarker.add(wrappedEvent);
  return wrappedEvent;
}

const originalDispatchEvent = window.dispatchEvent.bind(window);
window.dispatchEvent = function patchedDispatchEvent(event: Event): boolean {
  if (event instanceof CustomEvent && event.type === 'eip6963:announceProvider') {
    const wrappedEvent = createWrappedAnnounceEvent(event);
    if (wrappedEvent) {
      announceDispatchDepth += 1;
      try {
        return originalDispatchEvent(wrappedEvent);
      } finally {
        announceDispatchDepth -= 1;
      }
    }
  }
  return originalDispatchEvent(event);
};

// Capture-phase fallback in case a wallet cached window.dispatchEvent before our script ran
window.addEventListener(
  'eip6963:announceProvider',
  (event: Event) => {
    if (!(event instanceof CustomEvent)) return;
    const wrappedEvent = createWrappedAnnounceEvent(event);
    if (!wrappedEvent) return;
    event.stopImmediatePropagation();
    announceDispatchDepth += 1;
    try {
      originalDispatchEvent(wrappedEvent);
    } finally {
      announceDispatchDepth -= 1;
    }
  },
  true,
);

const patchedInPlaceProviders = new WeakSet<EIP1193Provider>();

function patchProviderMethodsInPlace(raw: EIP1193Provider): void {
  if (!raw || wrappedProviders.get(raw) === raw || patchedInPlaceProviders.has(raw)) {
    return;
  }
  const wrapped = wrapProvider(raw);
  try {
    Object.defineProperty(raw, 'request', {
      value: wrapped.request,
      configurable: true,
      writable: true,
    });
    patchedInPlaceProviders.add(raw);
  } catch {
    try {
      raw.request = wrapped.request;
      patchedInPlaceProviders.add(raw);
    } catch {
      // Non-writable instance property; prototype or EIP-6963 hook covers modern dApps
    }
  }
  if (typeof raw.sendAsync === 'function' && typeof wrapped.sendAsync === 'function') {
    try {
      raw.sendAsync = wrapped.sendAsync;
    } catch {
      // Ignore non-writable sendAsync
    }
  }
  if (typeof raw.send === 'function' && typeof wrapped.send === 'function') {
    try {
      raw.send = wrapped.send;
    } catch {
      // Ignore non-writable send
    }
  }
}

// 2. Hook legacy window.ethereum (pre-existing, late-injected, or overwritten via Object.defineProperty by real MetaMask)
function ensureWindowEthereumWrapped() {
  const win = window as unknown as { ethereum?: EIP1193Provider };
  if (!win.ethereum) return;
  // Check if win.ethereum is already one of our Proxy wrappers
  if (wrappedProviders.get(win.ethereum) === win.ethereum) return;

  const descriptor = Object.getOwnPropertyDescriptor(window, 'ethereum');
  if (!descriptor || descriptor.configurable) {
    let currentProvider: EIP1193Provider | undefined = wrapProvider(win.ethereum);
    Object.defineProperty(window, 'ethereum', {
      configurable: true,
      enumerable: true,
      get() {
        return currentProvider;
      },
      set(nextProvider: EIP1193Provider | undefined) {
        currentProvider = nextProvider ? wrapProvider(nextProvider) : undefined;
      },
    });
  } else {
    patchProviderMethodsInPlace(win.ethereum);
  }
}

function installWindowEthereumHook() {
  const win = window as unknown as { ethereum?: EIP1193Provider };
  const descriptor = Object.getOwnPropertyDescriptor(window, 'ethereum');
  if (!descriptor || descriptor.configurable) {
    let currentProvider: EIP1193Provider | undefined = win.ethereum
      ? wrapProvider(win.ethereum)
      : undefined;
    Object.defineProperty(window, 'ethereum', {
      configurable: true,
      enumerable: true,
      get() {
        return currentProvider;
      },
      set(nextProvider: EIP1193Provider | undefined) {
        currentProvider = nextProvider ? wrapProvider(nextProvider) : undefined;
      },
    });
  } else if (win.ethereum) {
    patchProviderMethodsInPlace(win.ethereum);
  }

  // Guard against a co-loaded wallet extension running AFTER us at document_start and calling
  // Object.defineProperty(window, 'ethereum', { value: rawProvider, configurable: false })
  queueMicrotask(ensureWindowEthereumWrapped);
  window.addEventListener('DOMContentLoaded', ensureWindowEthereumWrapped, { once: true });
  window.addEventListener('ethereum#initialized', ensureWindowEthereumWrapped, { once: true });

  // Trigger EIP-6963 re-announcement in case a wallet extension ran BEFORE us at document_start
  queueMicrotask(() => {
    try {
      originalDispatchEvent(new Event('eip6963:requestProvider'));
    } catch {
      // Ignore
    }
  });
}

installWindowEthereumHook();
