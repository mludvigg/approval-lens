import {
  BRIDGE_BOOT_ATTR,
  BRIDGE_INIT_TYPE,
  canonicalJson,
  CHANNEL,
  deepFreeze,
  hashRpcPayload,
  INSPECTION_TTL_MS,
  isInterceptedMethod,
  safeClone,
  type ContentDecisionMessage,
  type InpageCancelMessage,
  type InpageInspectMessage,
} from '../shared/protocol';
import type { InterceptedMethod, UserDecision } from '../core/types';
import {
  buildApprovedRpcPayload,
  extractInterceptableRpc,
  extractSessionScopesFromRpcMessage,
  resolveSessionAccount,
  type InterceptedMultichainRpc,
} from './multichainTransport';

// Capture unpoisoned intrinsics at document_start BEFORE any untrusted page <script> runs
const SafeProxy = window.Proxy;
const SafeWeakMap = window.WeakMap;
const SafeWeakSet = window.WeakSet;
const SafeMap = window.Map;
const SafeSet = window.Set;
const SafePromise = window.Promise;
const SafeError = window.Error;
const SafeCustomEvent = window.CustomEvent;
const SafeEvent = window.Event;
const SafeMessageEvent = window.MessageEvent;
const SafeReflect = window.Reflect;
const safeDefineProperty = Object.defineProperty;
const safeGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const safeFreeze = Object.freeze;
const safeIsArray = Array.isArray;
const safeNow = Date.now.bind(Date);
const safeGetRandomValues = crypto.getRandomValues.bind(crypto);
const safeAddEventListener = window.addEventListener.bind(window);
const safeRemoveEventListener = window.removeEventListener.bind(window);
const safeSetTimeout = window.setTimeout.bind(window);
const safeClearTimeout = window.clearTimeout.bind(window);
const safeStopImmediatePropagation = Event.prototype.stopImmediatePropagation;
const safePortPostMessage = MessagePort.prototype.postMessage;
const safePortStart = MessagePort.prototype.start;
const originalWindowPostMessage = window.postMessage.bind(window) as (...args: unknown[]) => void;
const originalDispatchEvent = window.dispatchEvent.bind(window);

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
  on?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  addListener?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  removeListener?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  off?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  [key: string]: unknown;
}

interface PendingResolver {
  expectedPayloadHash: string;
  resolve: (decision: { decision: UserDecision; reason?: string }) => void;
  timer: number;
  cleanup: () => void;
}

const REQUEST_TIMEOUT_MS = INSPECTION_TTL_MS;
const BRIDGE_PAIR_TIMEOUT_MS = 2_000;
const APPROVED_POST_CREDIT_TTL_MS = 5_000;

const pendingRequests = new SafeMap<string, PendingResolver>();
const wrappedProviders = new SafeWeakMap<EIP1193Provider, EIP1193Provider>();
const wrappedEventMarker = new SafeWeakSet<Event>();
const wrappedChromeConnectRuntimes = new SafeWeakSet<object>();
const wrappedChromeSendMsgRuntimes = new SafeWeakSet<object>();
const knownMetaMaskExtensionIds = new SafeSet<string>();
const globalMultichainSessionScopes = new SafeMap<string, string>();
const approvedWindowPostCredits = new SafeMap<string, number[]>();
let latestRawProviderRef: EIP1193Provider | null = null;

function grantApprovedPostCredit(method: string, frozenParams: unknown[]): void {
  const now = safeNow();
  for (const [k, expiryList] of approvedWindowPostCredits.entries()) {
    const active = expiryList.filter((exp) => exp >= now);
    if (active.length === 0) {
      approvedWindowPostCredits.delete(k);
    } else if (active.length !== expiryList.length) {
      approvedWindowPostCredits.set(k, active);
    }
  }
  const key = canonicalJson([method, frozenParams]);
  const existing = approvedWindowPostCredits.get(key) ?? [];
  existing.push(now + APPROVED_POST_CREDIT_TTL_MS);
  approvedWindowPostCredits.set(key, existing);
}

function consumeApprovedPostCredit(method: string, normalizedParams: unknown[]): boolean {
  const key = canonicalJson([method, normalizedParams]);
  const expiryList = approvedWindowPostCredits.get(key);
  if (!expiryList || expiryList.length === 0) return false;
  const now = safeNow();
  while (expiryList.length > 0) {
    const exp = expiryList.shift()!;
    if (exp >= now) {
      if (expiryList.length === 0) {
        approvedWindowPostCredits.delete(key);
      }
      return true;
    }
  }
  approvedWindowPostCredits.delete(key);
  return false;
}

let privateBridgePort: MessagePort | null = null;
const portReadyWaiters: Array<(port: MessagePort | null) => void> = [];

function generateHexBytes(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  safeGetRandomValues(bytes);
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function generateRequestId(): string {
  return generateHexBytes(16);
}

function createBlockedError(reason?: string): Error & { code: number } {
  const err = new SafeError(reason || 'Transaction blocked by Approval Lens.') as Error & {
    code: number;
  };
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
  if (safeIsArray(params)) return params;
  if (params === undefined || params === null) return [];
  return [params];
}

function handlePrivatePortMessage(event: MessageEvent): void {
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

  safeClearTimeout(pending.timer);
  pending.cleanup();
  pendingRequests.delete(data.requestId);

  if (data.decision === 'ALLOW') {
    if (
      typeof data.payloadHash !== 'string' ||
      data.payloadHash.toLowerCase() !== pending.expectedPayloadHash.toLowerCase()
    ) {
      pending.resolve({
        decision: 'BLOCK',
        reason: 'Payload integrity verification failed in inpage bridge (fail-closed).',
      });
      return;
    }
    pending.resolve({ decision: 'ALLOW' });
  } else {
    pending.resolve({
      decision: 'BLOCK',
      reason: typeof data.reason === 'string' ? data.reason : undefined,
    });
  }
}

/**
 * Pairs a private, unforgeable MessageChannel with the ISOLATED content script at document_start.
 * Once paired, ZERO wallet inspection requests or ALLOW decisions ever touch window.postMessage,
 * defeating MAIN-world postMessage ALLOW spoofing and requestId eavesdropping.
 */
function initPrivateBridgeReceiver(): void {
  const rootEl = document.documentElement;
  if (!rootEl) return;

  let expectedSecret = rootEl.getAttribute(BRIDGE_BOOT_ATTR);
  if (expectedSecret) {
    rootEl.removeAttribute(BRIDGE_BOOT_ATTR);
  } else {
    expectedSecret = generateHexBytes(32);
    rootEl.setAttribute(BRIDGE_BOOT_ATTR, expectedSecret);
    safeSetTimeout(() => {
      rootEl.removeAttribute(BRIDGE_BOOT_ATTR);
    }, 0);
  }

  const onPortHandshake = (event: MessageEvent) => {
    if (event.source !== window || expectedSecret === null) return;
    const data = event.data as { type?: unknown; secret?: unknown } | null;
    if (
      !data ||
      data.type !== BRIDGE_INIT_TYPE ||
      typeof data.secret !== 'string' ||
      data.secret !== expectedSecret ||
      !event.ports ||
      event.ports.length !== 1
    ) {
      return;
    }

    safeStopImmediatePropagation.call(event);
    safeRemoveEventListener('message', onPortHandshake, true);
    expectedSecret = null;

    const port = event.ports[0];
    port.onmessage = handlePrivatePortMessage;
    safePortStart.call(port);
    privateBridgePort = port;

    while (portReadyWaiters.length > 0) {
      const waiter = portReadyWaiters.shift();
      waiter?.(port);
    }
  };

  // Registered at document_start in capture phase BEFORE any page <script> can attach listeners
  safeAddEventListener('message', onPortHandshake, true);
}

function waitForPrivateBridgePort(): Promise<MessagePort | null> {
  if (privateBridgePort) return SafePromise.resolve(privateBridgePort);
  return new SafePromise((resolve) => {
    let settled = false;
    const timer = safeSetTimeout(() => {
      if (!settled) {
        settled = true;
        resolve(privateBridgePort);
      }
    }, BRIDGE_PAIR_TIMEOUT_MS);

    portReadyWaiters.push((port) => {
      if (!settled) {
        settled = true;
        safeClearTimeout(timer);
        resolve(port);
      }
    });
  });
}

function subscribeWalletInterruptEvents(
  provider: EIP1193Provider,
  onInterrupt: () => void,
): () => void {
  const events = ['accountsChanged', 'chainChanged', 'disconnect'] as const;
  const attach =
    typeof provider.on === 'function'
      ? provider.on.bind(provider)
      : typeof provider.addListener === 'function'
        ? provider.addListener.bind(provider)
        : null;
  if (!attach) return () => {};

  const detach =
    typeof provider.removeListener === 'function'
      ? provider.removeListener.bind(provider)
      : typeof provider.off === 'function'
        ? provider.off.bind(provider)
        : null;

  const listener = () => {
    onInterrupt();
  };

  for (let i = 0; i < events.length; i += 1) {
    try {
      attach(events[i], listener);
    } catch {
      // Ignore provider event registration errors
    }
  }

  return () => {
    if (!detach) return;
    for (let i = 0; i < events.length; i += 1) {
      try {
        detach(events[i], listener);
      } catch {
        // Ignore
      }
    }
  };
}

async function requestInspection(
  provider: EIP1193Provider,
  method: InterceptedMethod,
  frozenParams: unknown[],
  walletName: string,
  chainIdHex?: string,
  account?: string,
): Promise<{ decision: UserDecision; reason?: string }> {
  const port = await waitForPrivateBridgePort();
  if (!port) {
    return {
      decision: 'BLOCK',
      reason: 'Approval Lens isolated bridge unavailable (fail-closed).',
    };
  }

  const requestId = generateRequestId();
  const payloadHash = await hashRpcPayload(method, frozenParams);
  const expiresAt = Date.now() + REQUEST_TIMEOUT_MS;

  return new SafePromise((resolve) => {
    let cleanupEvents = () => {};
    const timer = safeSetTimeout(() => {
      cleanupEvents();
      pendingRequests.delete(requestId);
      resolve({ decision: 'BLOCK', reason: 'Approval Lens inspection timed out (fail-closed).' });
    }, REQUEST_TIMEOUT_MS);

    cleanupEvents = subscribeWalletInterruptEvents(provider, () => {
      const pending = pendingRequests.get(requestId);
      if (!pending) return;
      safeClearTimeout(pending.timer);
      pending.cleanup();
      pendingRequests.delete(requestId);

      const cancelMsg: InpageCancelMessage = {
        channel: CHANNEL,
        direction: 'TO_CONTENT',
        type: 'CANCEL_INSPECTION',
        requestId,
      };
      try {
        safePortPostMessage.call(port, cancelMsg);
      } catch {
        // Ignore bridge post errors on cancellation
      }

      pending.resolve({
        decision: 'BLOCK',
        reason: 'Review interrupted because wallet account, network, or connection changed.',
      });
    });

    pendingRequests.set(requestId, {
      expectedPayloadHash: payloadHash,
      resolve,
      timer,
      cleanup: cleanupEvents,
    });

    const message: InpageInspectMessage = {
      channel: CHANNEL,
      direction: 'TO_CONTENT',
      type: 'INSPECT_REQUEST',
      expiresAt,
      requestId,
      method,
      params: frozenParams,
      payloadHash,
      walletName,
      chainIdHex,
      account,
    };

    try {
      safePortPostMessage.call(port, message);
    } catch {
      safeClearTimeout(timer);
      cleanupEvents();
      pendingRequests.delete(requestId);
      resolve({
        decision: 'BLOCK',
        reason: 'Approval Lens bridge transmission failed (fail-closed).',
      });
    }
  });
}

async function resolveChainId(provider: EIP1193Provider): Promise<string | undefined> {
  try {
    const cid = await provider.request({ method: 'eth_chainId' });
    if (typeof cid === 'string' && cid.length > 0) return cid;
  } catch {
    // Fallback to provider.chainId property
  }
  if (typeof provider.chainId === 'string' && provider.chainId.startsWith('0x')) {
    return provider.chainId;
  }
  return undefined;
}

async function resolveActiveAccount(provider: EIP1193Provider): Promise<string | undefined> {
  try {
    const accounts = await provider.request({ method: 'eth_accounts' });
    if (
      safeIsArray(accounts) &&
      typeof accounts[0] === 'string' &&
      /^0x[0-9a-fA-F]{40}$/.test(accounts[0])
    ) {
      return accounts[0].toLowerCase();
    }
  } catch {
    // Non-fatal
  }
  return undefined;
}

async function verifyPreHandoffContext(
  provider: EIP1193Provider,
  expectedChainIdHex?: string,
  expectedAccount?: string,
): Promise<boolean> {
  const [currentChainIdHex, currentAccount] = await SafePromise.all([
    resolveChainId(provider),
    resolveActiveAccount(provider),
  ]);
  return (
    (expectedChainIdHex ?? '').toLowerCase() === (currentChainIdHex ?? '').toLowerCase() &&
    (expectedAccount ?? '').toLowerCase() === (currentAccount ?? '').toLowerCase()
  );
}

/**
 * Returns true if a JSON-RPC batch array contains any signing/intercepted or malformed entry
 * that could smuggle a wallet signature past single-payload inspection.
 */
function batchContainsInterceptedOrInvalidCall(batch: unknown[]): boolean {
  if (batch.length === 0) return false;
  for (let i = 0; i < batch.length; i += 1) {
    const item = batch[i] as { method?: unknown } | null | undefined;
    if (!item || typeof item !== 'object' || typeof item.method !== 'string') {
      return true;
    }
    if (isInterceptedMethod(item.method)) {
      return true;
    }
  }
  return false;
}

function wrapProvider(provider: EIP1193Provider, explicitWalletName?: string): EIP1193Provider {
  if (!provider || (typeof provider !== 'object' && typeof provider !== 'function')) {
    return provider;
  }
  const existing = wrappedProviders.get(provider);
  if (existing) return existing;
  if (provider.isMetaMask || !latestRawProviderRef) {
    latestRawProviderRef = provider;
  }

  const walletName = detectWalletName(provider, explicitWalletName);

  const proxy = new SafeProxy(provider, {
    get(target, prop, receiver) {
      if (prop === 'request') {
        return async (args: { method: string; params?: unknown[] | object }) => {
          if (safeIsArray(args)) {
            if (batchContainsInterceptedOrInvalidCall(args)) {
              throw createBlockedError(
                'JSON-RPC batch signing requests are blocked by Approval Lens.',
              );
            }
            return target.request(args as unknown as { method: string });
          }

          if (!args || !isInterceptedMethod(args.method)) {
            return target.request(args);
          }

          // TOCTOU mitigation: deep-clone & freeze params BEFORE inspection
          const frozenParams = deepFreeze(safeClone(normalizeParams(args.params)));
          const [chainIdHex, account] = await SafePromise.all([
            resolveChainId(target),
            resolveActiveAccount(target),
          ]);

          const outcome = await requestInspection(
            target,
            args.method,
            frozenParams,
            walletName,
            chainIdHex,
            account,
          );

          if (outcome.decision !== 'ALLOW') {
            throw createBlockedError(outcome.reason);
          }

          if (!(await verifyPreHandoffContext(target, chainIdHex, account))) {
            throw createBlockedError(
              'Wallet account or network changed before handoff (fail-closed).',
            );
          }

          // Allow the underlying EIP-1193 bridge (e.g. MetaMask WindowPostMessageStream)
          // to emit this exact pre-approved payload once without re-triggering inspection.
          grantApprovedPostCredit(args.method, frozenParams);

          // Forward the exact frozen snapshot the user reviewed
          return target.request({
            method: args.method,
            params: safeClone(frozenParams),
          });
        };
      }

      if (prop === 'sendAsync' && typeof target.sendAsync === 'function') {
        return (
          payload: { method: string; params?: unknown[] } | unknown[],
          cb: (err: unknown, response?: unknown) => void,
        ) => {
          if (safeIsArray(payload)) {
            if (batchContainsInterceptedOrInvalidCall(payload)) {
              cb(
                createBlockedError(
                  'JSON-RPC batch signing requests are blocked by Approval Lens.',
                ),
              );
              return;
            }
            return target.sendAsync!(
              payload as unknown as { method: string; params?: unknown[] },
              cb,
            );
          }

          if (!payload || !isInterceptedMethod(payload.method)) {
            return target.sendAsync!(payload, cb);
          }

          const frozenParams = deepFreeze(safeClone(normalizeParams(payload.params)));
          void SafePromise.all([resolveChainId(target), resolveActiveAccount(target)]).then(
            ([chainIdHex, account]) =>
              requestInspection(
                target,
                payload.method as InterceptedMethod,
                frozenParams,
                walletName,
                chainIdHex,
                account,
              ).then(async (outcome) => {
                if (outcome.decision !== 'ALLOW') {
                  cb(createBlockedError(outcome.reason));
                  return;
                }
                if (!(await verifyPreHandoffContext(target, chainIdHex, account))) {
                  cb(
                    createBlockedError(
                      'Wallet account or network changed before handoff (fail-closed).',
                    ),
                  );
                  return;
                }
                grantApprovedPostCredit(payload.method as InterceptedMethod, frozenParams);
                target.sendAsync!({ ...payload, params: safeClone(frozenParams) }, cb);
              }),
          );
        };
      }

      if (prop === 'send' && typeof target.send === 'function') {
        return (...sendArgs: unknown[]) => {
          const firstArg = sendArgs[0];
          const secondArg = sendArgs[1];

          // Form 0: JSON-RPC batch array smuggling via provider.send([...], cb?)
          if (safeIsArray(firstArg)) {
            if (batchContainsInterceptedOrInvalidCall(firstArg)) {
              const err = createBlockedError(
                'JSON-RPC batch signing requests are blocked by Approval Lens.',
              );
              if (typeof secondArg === 'function') {
                (secondArg as (e: unknown) => void)(err);
                return undefined;
              }
              return SafePromise.reject(err);
            }
            return target.send!(...sendArgs);
          }

          // Form 1: provider.send(method: string, params?: unknown[]) -> Promise
          if (typeof firstArg === 'string') {
            if (isInterceptedMethod(firstArg)) {
              return (proxy.request as EIP1193Provider['request'])({
                method: firstArg,
                params: normalizeParams(secondArg),
              });
            }
            return target.send!(...sendArgs);
          }

          // Form 2 & Form 3: provider.send(payloadObject, callback?)
          const payload = firstArg as
            | { id?: unknown; method?: string; params?: unknown[] }
            | undefined;
          if (payload && typeof payload === 'object' && isInterceptedMethod(payload.method)) {
            const cb = secondArg as ((err: unknown, response?: unknown) => void) | undefined;
            if (typeof cb === 'function') {
              if (typeof proxy.sendAsync === 'function') {
                return proxy.sendAsync(
                  { method: payload.method, params: normalizeParams(payload.params) },
                  cb,
                );
              }
              void (proxy.request as EIP1193Provider['request'])({
                method: payload.method,
                params: normalizeParams(payload.params),
              }).then(
                (result) => cb(null, { id: payload.id, jsonrpc: '2.0', result }),
                (error) => cb(error),
              );
              return undefined;
            }

            // 1-arg legacy provider.send(payloadObject) without callback: NEVER bypass to target.send!
            return (proxy.request as EIP1193Provider['request'])({
              method: payload.method,
              params: normalizeParams(payload.params),
            }).then((result) => ({
              id: payload.id,
              jsonrpc: '2.0',
              result,
            }));
          }

          return target.send!(...sendArgs);
        };
      }

      if (prop === 'providers' && safeIsArray(target.providers)) {
        return target.providers.map((sub) => wrapProvider(sub));
      }

      const value = SafeReflect.get(target, prop, receiver);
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
  if (
    !detail.provider ||
    (typeof detail.provider !== 'object' && typeof detail.provider !== 'function')
  ) {
    return null;
  }
  const wrapped = wrapProvider(detail.provider, detail.info?.name);
  if (detail.provider === wrapped) {
    wrappedEventMarker.add(event);
    return null;
  }
  const wrappedEvent = new SafeCustomEvent('eip6963:announceProvider', {
    detail: safeFreeze({
      ...detail,
      provider: wrapped,
    }),
  });
  wrappedEventMarker.add(wrappedEvent);
  return wrappedEvent;
}

function recordCaip294Announce(detail: unknown): void {
  if (!detail || typeof detail !== 'object') return;
  const params = (detail as { params?: unknown }).params as
    | { rdns?: unknown; targets?: unknown }
    | undefined;
  if (!params || typeof params !== 'object') return;
  const rdns = typeof params.rdns === 'string' ? params.rdns.toLowerCase() : '';
  const targets = params.targets;
  if (!safeIsArray(targets)) return;
  for (let i = 0; i < targets.length; i += 1) {
    const entry = targets[i] as { type?: unknown; value?: unknown } | undefined;
    if (
      entry &&
      typeof entry === 'object' &&
      entry.type === 'caip-348' &&
      typeof entry.value === 'string' &&
      entry.value.length > 0 &&
      rdns.includes('metamask')
    ) {
      knownMetaMaskExtensionIds.add(entry.value);
    }
  }
}

window.dispatchEvent = function patchedDispatchEvent(event: Event): boolean {
  if (event instanceof SafeCustomEvent && event.type === 'eip6963:announceProvider') {
    const wrappedEvent = createWrappedAnnounceEvent(event);
    if (wrappedEvent) {
      announceDispatchDepth += 1;
      try {
        return originalDispatchEvent(wrappedEvent);
      } finally {
        announceDispatchDepth -= 1;
      }
    }
  } else if (event instanceof SafeCustomEvent && event.type === 'caip294:wallet_announce') {
    recordCaip294Announce(event.detail);
    installChromeRuntimeTransportHook();
  }
  return originalDispatchEvent(event);
};

safeAddEventListener(
  'caip294:wallet_announce',
  (event: Event) => {
    if (event instanceof SafeCustomEvent) {
      recordCaip294Announce(event.detail);
      installChromeRuntimeTransportHook();
    }
  },
  true,
);

safeAddEventListener(
  'message',
  (event: Event) => {
    if (!(event instanceof SafeMessageEvent)) return;
    if (event.origin !== window.location.origin || event.source !== window) return;
    const msg = event.data as {
      target?: unknown;
      data?: { name?: unknown; data?: unknown };
    } | null;
    if (!msg || typeof msg !== 'object' || msg.target !== 'metamask-inpage') return;
    const stream = msg.data;
    if (!stream || typeof stream !== 'object') return;
    const payload = stream.data as { result?: { extensionId?: unknown } } | undefined;
    if (
      stream.name === 'metamask-provider' &&
      typeof payload?.result?.extensionId === 'string' &&
      payload.result.extensionId.length > 0
    ) {
      knownMetaMaskExtensionIds.add(payload.result.extensionId);
    }
    extractSessionScopesFromRpcMessage(payload, globalMultichainSessionScopes);
  },
  true,
);

// Capture-phase fallback in case a wallet cached window.dispatchEvent before our script ran
safeAddEventListener(
  'eip6963:announceProvider',
  (event: Event) => {
    if (!(event instanceof SafeCustomEvent)) return;
    const wrappedEvent = createWrappedAnnounceEvent(event);
    if (!wrappedEvent) return;
    safeStopImmediatePropagation.call(event);
    announceDispatchDepth += 1;
    try {
      originalDispatchEvent(wrappedEvent);
    } finally {
      announceDispatchDepth -= 1;
    }
  },
  true,
);

const patchedInPlaceProviders = new SafeWeakSet<EIP1193Provider>();

function patchProviderMethodsInPlace(raw: EIP1193Provider): void {
  if (!raw || wrappedProviders.get(raw) === raw || patchedInPlaceProviders.has(raw)) {
    return;
  }
  const wrapped = wrapProvider(raw);
  try {
    safeDefineProperty(raw, 'request', {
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
      // Non-writable instance property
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
  if (wrappedProviders.get(win.ethereum) === win.ethereum) return;

  const descriptor = safeGetOwnPropertyDescriptor(window, 'ethereum');
  if (!descriptor || descriptor.configurable) {
    let currentProvider: EIP1193Provider | undefined = wrapProvider(win.ethereum);
    safeDefineProperty(window, 'ethereum', {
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
  const descriptor = safeGetOwnPropertyDescriptor(window, 'ethereum');
  if (!descriptor || descriptor.configurable) {
    let currentProvider: EIP1193Provider | undefined = win.ethereum
      ? wrapProvider(win.ethereum)
      : undefined;
    safeDefineProperty(window, 'ethereum', {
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

  queueMicrotask(ensureWindowEthereumWrapped);
  safeAddEventListener('DOMContentLoaded', ensureWindowEthereumWrapped, { once: true });
  safeAddEventListener('ethereum#initialized', ensureWindowEthereumWrapped, { once: true });

  queueMicrotask(() => {
    try {
      originalDispatchEvent(new SafeEvent('eip6963:requestProvider'));
    } catch {
      // Ignore
    }
  });
}

async function resolveFallbackChainIdHex(): Promise<string | undefined> {
  if (latestRawProviderRef) {
    return resolveChainId(latestRawProviderRef);
  }
  return undefined;
}

async function resolveFallbackAccount(): Promise<string | undefined> {
  if (latestRawProviderRef) {
    return resolveActiveAccount(latestRawProviderRef);
  }
  return undefined;
}

async function inspectExtractedMultichainRpc(
  extracted: InterceptedMultichainRpc,
  interruptTarget: EIP1193Provider,
  walletName: string,
  portSessionScopes?: Map<string, string>,
): Promise<{ decision: UserDecision; frozenParams: unknown[]; reason?: string }> {
  const frozenParams = deepFreeze(safeClone(extracted.normalizedParams));
  const chainIdHex = extracted.explicitChainIdHex ?? (await resolveFallbackChainIdHex());
  const account =
    extracted.explicitAccount ??
    (portSessionScopes
      ? resolveSessionAccount(portSessionScopes, extracted.scope, chainIdHex)
      : undefined) ??
    resolveSessionAccount(globalMultichainSessionScopes, extracted.scope, chainIdHex) ??
    (await resolveFallbackAccount());

  const outcome = await requestInspection(
    interruptTarget,
    extracted.method,
    frozenParams,
    walletName,
    chainIdHex,
    account,
  );
  return {
    decision: outcome.decision,
    frozenParams,
    reason: outcome.reason,
  };
}

interface ChromePortLike {
  postMessage: (msg: unknown) => void;
  disconnect: () => void;
  onMessage: {
    addListener: (cb: (msg: unknown) => void) => void;
    removeListener: (cb: (msg: unknown) => void) => void;
    hasListener: (cb: (msg: unknown) => void) => boolean;
    [key: string]: unknown;
  };
  onDisconnect: {
    addListener: (cb: () => void) => void;
    removeListener?: (cb: () => void) => void;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

function wrapChromePort(rawPort: ChromePortLike, extensionId?: string): ChromePortLike {
  const origPostMessage = rawPort.postMessage.bind(rawPort);
  const origOnMsg = rawPort.onMessage;
  const origAddListener = origOnMsg.addListener.bind(origOnMsg);
  const origRemoveListener = origOnMsg.removeListener.bind(origOnMsg);
  const origHasListener = origOnMsg.hasListener.bind(origOnMsg);
  const origOnDisconnect = rawPort.onDisconnect;
  const origDisconnectAdd = origOnDisconnect.addListener.bind(origOnDisconnect);

  const userListeners = new SafeSet<(msg: unknown) => void>();
  const interruptHandlers = new SafeSet<() => void>();
  const portSessionScopes = new SafeMap<string, string>();
  let portDisconnected = false;

  const fireInterrupts = () => {
    for (const handler of interruptHandlers) {
      try {
        handler();
      } catch {
        // Ignore handler errors
      }
    }
  };

  origDisconnectAdd(() => {
    portDisconnected = true;
    fireInterrupts();
  });

  origAddListener((msg: unknown) => {
    const rpcPayload =
      msg && typeof msg === 'object' && (msg as { type?: unknown }).type === 'caip-348'
        ? (msg as { data?: unknown }).data
        : msg;
    const prevScopes = new Map(portSessionScopes);
    const updated = extractSessionScopesFromRpcMessage(rpcPayload, portSessionScopes);
    if (updated) {
      extractSessionScopesFromRpcMessage(rpcPayload, globalMultichainSessionScopes);
      let scopeAccountChanged = prevScopes.size > 0 && portSessionScopes.size === 0;
      if (!scopeAccountChanged && prevScopes.size > 0) {
        for (const [scopeKey, prevAcct] of prevScopes.entries()) {
          const nextAcct = portSessionScopes.get(scopeKey);
          if (nextAcct !== undefined && nextAcct !== prevAcct) {
            scopeAccountChanged = true;
            break;
          }
        }
      }
      if (scopeAccountChanged) {
        fireInterrupts();
      }
    }
  });

  const interruptProviderProxy: EIP1193Provider = {
    request: () => SafePromise.resolve(undefined),
    on(event: string, listener: () => void) {
      if (event === 'disconnect' || event === 'accountsChanged' || event === 'chainChanged') {
        interruptHandlers.add(listener);
      }
    },
    removeListener(event: string, listener: () => void) {
      if (event === 'disconnect' || event === 'accountsChanged' || event === 'chainChanged') {
        interruptHandlers.delete(listener);
      }
    },
  };

  const dispatchSyntheticPortError = (
    rpcId: unknown,
    reason: string,
    isCaip348Envelope: boolean,
  ) => {
    const errRpc = {
      id: rpcId ?? null,
      jsonrpc: '2.0',
      error: {
        code: 4001,
        message: reason,
      },
    };
    const envelope = isCaip348Envelope ? { type: 'caip-348', data: errRpc } : errRpc;
    queueMicrotask(() => {
      for (const listener of userListeners) {
        try {
          listener(safeClone(envelope));
        } catch {
          // Ignore listener exceptions
        }
      }
    });
  };

  const onMessageProxy = new SafeProxy(origOnMsg, {
    get(target, prop, receiver) {
      if (prop === 'addListener') {
        return (cb: (msg: unknown) => void) => {
          if (typeof cb === 'function') {
            userListeners.add(cb);
          }
          return origAddListener(cb);
        };
      }
      if (prop === 'removeListener') {
        return (cb: (msg: unknown) => void) => {
          if (typeof cb === 'function') {
            userListeners.delete(cb);
          }
          return origRemoveListener(cb);
        };
      }
      if (prop === 'hasListener') {
        return (cb: (msg: unknown) => void) => origHasListener(cb);
      }
      const value = SafeReflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });

  const walletName =
    extensionId && knownMetaMaskExtensionIds.has(extensionId)
      ? 'MetaMask'
      : extensionId
        ? 'MetaMask / Multichain Wallet'
        : 'Browser Wallet';

  const wrappedPostMessage = (rawMessage: unknown): void => {
    if (!rawMessage || typeof rawMessage !== 'object') {
      origPostMessage(rawMessage);
      return;
    }

    const clonedMsg = safeClone(rawMessage) as Record<string, unknown>;
    const isCaip348Envelope =
      !safeIsArray(clonedMsg) && clonedMsg.type === 'caip-348' && 'data' in clonedMsg;
    const rpcPayload = isCaip348Envelope ? clonedMsg.data : clonedMsg;
    const extracted = extractInterceptableRpc(rpcPayload);

    if (extracted.kind === 'PASSTHROUGH') {
      origPostMessage(rawMessage);
      return;
    }

    if (extracted.kind === 'BATCH_BLOCK') {
      dispatchSyntheticPortError(
        extracted.rpcId,
        'JSON-RPC batch signing requests are blocked by Approval Lens.',
        isCaip348Envelope,
      );
      return;
    }

    if (portDisconnected) {
      dispatchSyntheticPortError(
        extracted.rpcId,
        'Wallet connection closed before Approval Lens inspection completed (fail-closed).',
        isCaip348Envelope,
      );
      return;
    }

    void inspectExtractedMultichainRpc(
      extracted,
      interruptProviderProxy,
      walletName,
      portSessionScopes,
    ).then(({ decision, frozenParams, reason }) => {
      if (decision !== 'ALLOW' || portDisconnected) {
        dispatchSyntheticPortError(
          extracted.rpcId,
          reason || 'Transaction blocked by Approval Lens.',
          isCaip348Envelope,
        );
        return;
      }
      const approvedRpc = buildApprovedRpcPayload(
        rpcPayload as Record<string, unknown>,
        extracted,
        frozenParams,
      );
      const approvedEnvelope = isCaip348Envelope
        ? { ...clonedMsg, data: approvedRpc }
        : approvedRpc;
      origPostMessage(approvedEnvelope);
    });
  };

  return new SafeProxy(rawPort, {
    get(target, prop, receiver) {
      if (prop === 'postMessage') {
        return wrappedPostMessage;
      }
      if (prop === 'onMessage') {
        return onMessageProxy;
      }
      const value = SafeReflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function installChromeRuntimeTransportHook(): void {
  const win = window as unknown as {
    chrome?: {
      runtime?: {
        connect?: (...args: unknown[]) => ChromePortLike;
        sendMessage?: (...args: unknown[]) => unknown;
      };
    };
  };
  const runtime = win.chrome?.runtime;
  if (!runtime || typeof runtime !== 'object') {
    return;
  }

  if (typeof runtime.connect === 'function' && !wrappedChromeConnectRuntimes.has(runtime)) {
    const origConnect = runtime.connect.bind(runtime);
    const wrappedConnect = function patchedChromeConnect(
      this: unknown,
      ...args: unknown[]
    ): ChromePortLike {
      const extensionId = typeof args[0] === 'string' ? args[0] : undefined;
      const rawPort = SafeReflect.apply(origConnect, runtime, args) as ChromePortLike;
      return wrapChromePort(rawPort, extensionId);
    };
    try {
      safeDefineProperty(runtime, 'connect', {
        value: wrappedConnect,
        writable: false,
        configurable: true,
      });
      wrappedChromeConnectRuntimes.add(runtime);
    } catch {
      try {
        runtime.connect = wrappedConnect;
        wrappedChromeConnectRuntimes.add(runtime);
      } catch {
        // Ignore if non-writable
      }
    }
  }

  if (typeof runtime.sendMessage === 'function' && !wrappedChromeSendMsgRuntimes.has(runtime)) {
    const origSendMessage = runtime.sendMessage.bind(runtime);
    const wrappedSendMessage = function patchedChromeSendMessage(
      this: unknown,
      ...args: unknown[]
    ): unknown {
      const firstIsExtId = typeof args[0] === 'string';
      const extensionId = firstIsExtId ? (args[0] as string) : undefined;
      const msgIndex = firstIsExtId ? 1 : 0;
      const rawMsg = args[msgIndex];
      if (!rawMsg || typeof rawMsg !== 'object') {
        return SafeReflect.apply(origSendMessage, runtime, args);
      }

      const clonedMsg = safeClone(rawMsg) as Record<string, unknown>;
      const isCaip348Envelope =
        !safeIsArray(clonedMsg) && clonedMsg.type === 'caip-348' && 'data' in clonedMsg;
      const rpcPayload = isCaip348Envelope ? clonedMsg.data : clonedMsg;
      const extracted = extractInterceptableRpc(rpcPayload);
      if (extracted.kind === 'PASSTHROUGH') {
        return SafeReflect.apply(origSendMessage, runtime, args);
      }

      const lastArg = args[args.length - 1];
      const callback = typeof lastArg === 'function' ? (lastArg as (res?: unknown) => void) : null;
      const runInspection = async () => {
        if (extracted.kind === 'BATCH_BLOCK') {
          throw createBlockedError(
            'JSON-RPC batch signing requests are blocked by Approval Lens.',
          );
        }
        const walletName =
          extensionId && knownMetaMaskExtensionIds.has(extensionId) ? 'MetaMask' : 'Browser Wallet';
        const { decision, frozenParams, reason } = await inspectExtractedMultichainRpc(
          extracted,
          { request: () => SafePromise.resolve(undefined) },
          walletName,
        );
        if (decision !== 'ALLOW') {
          throw createBlockedError(reason);
        }
        const approvedRpc = buildApprovedRpcPayload(
          rpcPayload as Record<string, unknown>,
          extracted,
          frozenParams,
        );
        const nextArgs = [...args];
        nextArgs[msgIndex] = isCaip348Envelope
          ? { ...clonedMsg, data: approvedRpc }
          : approvedRpc;
        return SafeReflect.apply(origSendMessage, runtime, nextArgs);
      };

      if (callback) {
        void runInspection().catch((err) => {
          callback({
            type: isCaip348Envelope ? 'caip-348' : undefined,
            error: { code: 4001, message: (err as Error)?.message || 'Blocked by Approval Lens.' },
          });
        });
        return undefined;
      }
      return runInspection();
    };
    try {
      safeDefineProperty(runtime, 'sendMessage', {
        value: wrappedSendMessage,
        writable: false,
        configurable: true,
      });
      wrappedChromeSendMsgRuntimes.add(runtime);
    } catch {
      try {
        runtime.sendMessage = wrappedSendMessage;
        wrappedChromeSendMsgRuntimes.add(runtime);
      } catch {
        // Ignore if non-writable
      }
    }
  }
}

function dispatchSyntheticWindowStreamError(
  streamName: string,
  rpcId: unknown,
  reason: string,
): void {
  try {
    const errEvent = new SafeMessageEvent('message', {
      data: {
        target: 'metamask-inpage',
        data: {
          name: streamName,
          data: {
            id: rpcId ?? null,
            jsonrpc: '2.0',
            error: {
              code: 4001,
              message: reason,
            },
          },
        },
      },
      origin: window.location.origin,
      source: window,
    });
    originalDispatchEvent(errEvent);
  } catch {
    // Ignore dispatch failures
  }
}

function installWindowPostMessageHook(): void {
  const patchedPostMessage = function approvalLensWindowPostMessage(
    this: unknown,
    message: unknown,
    ...restArgs: unknown[]
  ): void {
    if (
      !message ||
      typeof message !== 'object' ||
      (message as { target?: unknown }).target !== 'metamask-contentscript'
    ) {
      originalWindowPostMessage(message, ...restArgs);
      return;
    }

    const rawData = (message as { data?: unknown }).data;
    if (!rawData || typeof rawData !== 'object') {
      originalWindowPostMessage(message, ...restArgs);
      return;
    }

    const clonedMsg = safeClone(message) as {
      target?: unknown;
      data?: { name?: unknown; data?: unknown };
    };
    if (
      clonedMsg.target !== 'metamask-contentscript' ||
      !clonedMsg.data ||
      typeof clonedMsg.data !== 'object'
    ) {
      originalWindowPostMessage(message, ...restArgs);
      return;
    }

    const streamName = typeof clonedMsg.data.name === 'string' ? clonedMsg.data.name : '';
    const rpcPayload = clonedMsg.data.data;
    const extracted = extractInterceptableRpc(rpcPayload);

    if (extracted.kind === 'PASSTHROUGH') {
      originalWindowPostMessage(message, ...restArgs);
      return;
    }

    // If wrapProvider() already inspected & approved this exact payload for MetaMask's
    // internal metamask-provider duplex stream, consume its 1-time credit and pass through.
    if (
      streamName === 'metamask-provider' &&
      extracted.kind === 'INTERCEPT' &&
      consumeApprovedPostCredit(extracted.method, extracted.normalizedParams)
    ) {
      originalWindowPostMessage(message, ...restArgs);
      return;
    }

    if (extracted.kind === 'BATCH_BLOCK') {
      dispatchSyntheticWindowStreamError(
        streamName || 'metamask-multichain-provider',
        extracted.rpcId,
        'JSON-RPC batch signing requests are blocked by Approval Lens.',
      );
      return;
    }

    const clonedRestArgs = safeClone(restArgs) as unknown[];
    void inspectExtractedMultichainRpc(
      extracted,
      { request: () => SafePromise.resolve(undefined) },
      'MetaMask',
    ).then(
      ({ decision, frozenParams, reason }) => {
        if (decision !== 'ALLOW') {
          dispatchSyntheticWindowStreamError(
            streamName || 'metamask-multichain-provider',
            extracted.rpcId,
            reason || 'Transaction blocked by Approval Lens.',
          );
          return;
        }
        const approvedRpc = buildApprovedRpcPayload(
          rpcPayload as Record<string, unknown>,
          extracted,
          frozenParams,
        );
        originalWindowPostMessage(
          {
            ...clonedMsg,
            data: {
              ...clonedMsg.data,
              data: approvedRpc,
            },
          },
          ...clonedRestArgs,
        );
      },
    );
  };

  try {
    safeDefineProperty(window, 'postMessage', {
      value: patchedPostMessage,
      writable: false,
      configurable: true,
    });
  } catch {
    try {
      (window as unknown as { postMessage: typeof patchedPostMessage }).postMessage =
        patchedPostMessage;
    } catch {
      // Ignore if non-writable
    }
  }
}

initPrivateBridgeReceiver();
installWindowEthereumHook();
installChromeRuntimeTransportHook();
installWindowPostMessageHook();
queueMicrotask(installChromeRuntimeTransportHook);
safeAddEventListener('DOMContentLoaded', installChromeRuntimeTransportHook, { once: true });
safeAddEventListener('load', installChromeRuntimeTransportHook, { once: true });
