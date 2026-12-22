import type { CachedAbiEntry } from '../core/abiLookup';
import { buildSanitizedReport } from '../core/report';
import { analyzeRequest } from '../core/analyzer';
import { validateCustomRpcUrl } from '../core/rpc';
import type {
  ExtensionSettings,
  HistoryRecord, ReviewResolution,
  InspectionRequest,
  InspectionResult,
  UserDecision,
} from '../core/types';
import {
  INSPECTION_TTL_MS,
  MAINNET_RELEASE,
  MAX_IPC_PAYLOAD_CHARS,
  RESTRICTED_BETA,
  type BackgroundMessage,
} from '../shared/protocol';
import {
  isPrivilegedExtensionPageSender,
  PendingSessionStore,
  INTERRUPTED_PREFIX,
  PopupStormLimiter,
  verifyBridgePayloadHash,
  type SessionStorageLike,
} from './securityGuards';

const SETTINGS_KEY = 'approvalLensSettings';
const HISTORY_KEY = 'approvalLensHistory';

const MAX_HISTORY = 30;
const MAX_ABI_CACHE = 100;

const DEFAULT_SETTINGS: ExtensionSettings = {
  enabled: true,
  rpcEnrichmentEnabled: false, // Local-first by default (0 external network calls)
  abiLookupEnabled: false, // Opt-in Sourcify/4byte lookup (OFF by default)
  customRpcUrl: '',
  theme: 'light',
};

const abiSessionCache = new Map<string, CachedAbiEntry | string | null>();

const chromeSessionAdapter: SessionStorageLike = {
  get: (key: string) => chrome.storage.session.get(key),
  getAll: () => chrome.storage.session.get(null),
  set: (items: Record<string, unknown>) => chrome.storage.session.set(items),
  remove: (key: string) => chrome.storage.session.remove(key),
};

const stormLimiter = new PopupStormLimiter({
  maxConcurrentPerOrigin: 1,
  maxConcurrentGlobal: 3,
  maxRequestsPerWindow: 8,
  windowMs: 5_000,
});

const sessionStore = new PendingSessionStore(chromeSessionAdapter, RESTRICTED_BETA,recordHistoryEntry);
const activeReviewPorts = new Set<chrome.runtime.Port>();

// Register MV3 listeners synchronously. Gate reads and writes on local storage isolation.
const localReady = (async () => {
  try {
    await chrome.storage.local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
    return true;
  } catch {
    return false;
  }
})();
void sessionStore.sweep().catch(() => console.warn('[Approval Lens] Session cleanup unavailable.'));

function screenSettings(settings: ExtensionSettings, popup: boolean) {
  const {locale, theme, betaAcknowledged, mainnetOnboardingCompleted, rpcEnrichmentEnabled,
    abiLookupEnabled, enabled, customRpcUrl} = settings;
  return {locale, theme, betaAcknowledged, mainnetOnboardingCompleted, rpcEnrichmentEnabled,
    abiLookupEnabled, ...(popup ? {enabled, customRpcUrl} : {})};
}

async function getSettings(): Promise<ExtensionSettings> {
  if (!await localReady) throw new Error('Cannot isolate settings');
  const stored = await chrome.storage.local.get(SETTINGS_KEY);
  return {
    ...DEFAULT_SETTINGS,
    ...(stored[SETTINGS_KEY] as Partial<ExtensionSettings> | undefined),
  };
}

async function saveSettings(
  partial: Partial<ExtensionSettings>,
): Promise<{ ok: true; settings: ExtensionSettings } | { ok: false; error: string }> {
  const sanitizedPatch: Partial<ExtensionSettings> = { ...partial };
  if (typeof sanitizedPatch.customRpcUrl === 'string') {
    const check = validateCustomRpcUrl(sanitizedPatch.customRpcUrl);
    if (!check.valid) {
      return { ok: false, error: check.error ?? 'Invalid custom RPC URL.' };
    }
    sanitizedPatch.customRpcUrl = check.normalizedUrl;
  }

  const current = await getSettings();
  const next: ExtensionSettings = { ...current, ...sanitizedPatch };
  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  return { ok: true, settings: next };
}

async function getHistory(): Promise<HistoryRecord[]> {
  const stored = await chrome.storage.session.get(HISTORY_KEY);
  return (stored[HISTORY_KEY] as HistoryRecord[] | undefined) ?? [];
}

// Different origins can finish at the same time. Serialize read-modify-write and clear.
let historyWrites = Promise.resolve();
function updateHistory(record?: HistoryRecord): Promise<void> {
  const write = historyWrites.then(async () => {
    const next = record ? [record, ...await getHistory()].slice(0, MAX_HISTORY) : [];
    await chrome.storage.session.set({ [HISTORY_KEY]: next });
  });
  historyWrites = write.catch(() => {});
  return write;
}

function parseOriginSafe(url?: string): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

async function recordHistoryEntry(
  requestId: string,
  result: InspectionResult,
  decision: UserDecision,
  resolution: ReviewResolution,
): Promise<void> {
  stormLimiter.release(requestId);
  if (result.decoded.kind === 'PERSONAL_SIGN' || result.decoded.kind === 'TYPED_DATA_GENERIC') {
    const {headline, decoded, findings, assessment} = buildSanitizedReport(result);
    result = {...result, headline, decoded, findings, assessment};
  }
  await updateHistory({
    requestId,
    timestamp: new Date().toISOString(),
    origin: result.request.origin,
    method: result.request.method,
    verdict: result.verdict,
    headline: result.headline,
    decision,
    resolution,
    // History never needs the frozen transaction payload. Keep the digest and interpreted evidence.
    result: {...result,request:{...result.request,params:[]}},
  }).catch(() => {});
}

// Fail-closed: closing the isolated review popup window blocks the request (even after a cold SW restart)
chrome.windows.onRemoved.addListener((closedWindowId) => {
  void sessionStore.handleWindowRemoved(closedWindowId);
});

chrome.runtime.onInstalled.addListener(() => {
  const modeTag = RESTRICTED_BETA
    ? 'Sepolia Closed Beta'
    : MAINNET_RELEASE
      ? 'Mainnet RC'
      : 'Dev';
  console.info(`[Approval Lens] Service worker ready (v0.6.0-rc.1 · ${modeTag})`);
});

// Keep MV3 service worker alive while any isolated Review Popup Window is open
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'approval-lens-review-keepalive') return;
  activeReviewPorts.add(port);
  port.onDisconnect.addListener(() => {
    activeReviewPorts.delete(port);
  });
  port.onMessage.addListener((msg: unknown) => {
    if (msg && typeof msg === 'object' && (msg as { type?: string }).type === 'PING') {
      port.postMessage({ type: 'PONG', ts: Date.now() });
    }
  });
});

chrome.runtime.onMessage.addListener(
  (
    message: BackgroundMessage,
    sender: chrome.runtime.MessageSender,
    sendResponse: (response: unknown) => void,
  ) => {
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') {
      return false;
    }

    if (message.type === 'INSPECT_REQUEST') {
      const verifiedOrigin =
        sender.origin || parseOriginSafe(sender.url) || 'unknown-origin';

      // Synchronously acquire popup-storm concurrency & rate-limit slot BEFORE the first await
      const slot = stormLimiter.tryAcquire(verifiedOrigin, message.requestId);
      if (!slot.allowed) {
        sendResponse({
          status: 'DECIDED',
          decision: 'BLOCK',
          reason: slot.reason,
        });
        return false;
      }

      void (async () => {
        try {
          let serializedParamsLen = 0;
          try {
            serializedParamsLen = JSON.stringify(message.params).length;
          } catch {
            sendResponse({
              status: 'DECIDED',
              decision: 'BLOCK',
              reason: 'Unserializable RPC payload rejected (fail-closed).',
            });
            return;
          }
          if (serializedParamsLen > MAX_IPC_PAYLOAD_CHARS) {
            sendResponse({
              status: 'DECIDED',
              decision: 'BLOCK',
              reason: 'Oversized RPC payload rejected (DoS protection).',
            });
            return;
          }

          // Recompute SHA-256 in the trusted background worker AND verify bridge integrity
          const hashCheck = await verifyBridgePayloadHash(
            message.method,
            message.params,
            message.payloadHash,
          );
          if (!hashCheck.ok) {
            sendResponse({
              status: 'DECIDED',
              decision: 'BLOCK',
              reason: 'Payload integrity hash mismatch across bridge (fail-closed).',
            });
            return;
          }

          const now = Date.now();
          const requestedExpiresAt =
            typeof message.expiresAt === 'number' && Number.isFinite(message.expiresAt)
              ? message.expiresAt
              : now + INSPECTION_TTL_MS;
          const effectiveExpiresAt = Math.min(now + INSPECTION_TTL_MS, requestedExpiresAt);
          if (effectiveExpiresAt <= now) {
            sendResponse({
              status: 'DECIDED',
              decision: 'BLOCK',
              reason: 'Inspection expired. Start a new request.',
            });
            return;
          }

          await sessionStore.sweep();
          const settings = await getSettings();
          if (!settings.enabled) {
            sendResponse({
              status: 'DECIDED',
              decision: 'ALLOW',
              payloadHash: hashCheck.verifiedHash,
              reason: 'Approval Lens is paused.',
            });
            return;
          }

          const topLevelOrigin = parseOriginSafe(sender.tab?.url);

          const request: InspectionRequest = {
            requestId: message.requestId,
            createdAt: new Date().toISOString(),
            method: message.method,
            params: message.params,
            payloadHash: hashCheck.verifiedHash,
            origin: verifiedOrigin,
            topLevelOrigin:
              topLevelOrigin && topLevelOrigin !== verifiedOrigin
                ? topLevelOrigin
                : undefined,
            walletName: message.walletName,
            chainIdHex: message.chainIdHex,
            account: message.account,
          };

          if (abiSessionCache.size > MAX_ABI_CACHE) {
            const oldestKey = abiSessionCache.keys().next().value;
            if (oldestKey !== undefined) abiSessionCache.delete(oldestKey);
          }

          const result = await analyzeRequest(request, {
            enforceSepoliaOnly: RESTRICTED_BETA,
            mainnetPolicy: MAINNET_RELEASE,
            rpcEnrichmentEnabled: settings.rpcEnrichmentEnabled,
            abiLookupEnabled: settings.abiLookupEnabled,
            customRpcUrl: settings.customRpcUrl,
            abiCache: abiSessionCache,
          });

          const createdAtMs = effectiveExpiresAt - INSPECTION_TTL_MS;
          await sessionStore.createPending({
            requestId: request.requestId,
            result,
            payloadHash: hashCheck.verifiedHash,
            senderOrigin: verifiedOrigin,
            tabId: sender.tab?.id,
            frameId: sender.frameId, documentId: sender.documentId,
            nowMs: createdAtMs,
          });

          const decisionPromise = sessionStore.waitInMemory(
            request.requestId,
            effectiveExpiresAt - Date.now(),
          );

          const reviewUrl = chrome.runtime.getURL(
            `review.html?id=${encodeURIComponent(request.requestId)}`,
          );

          const win = await chrome.windows.create({
            url: reviewUrl,
            type: 'popup',
            width: 520,
            height: 760,
            focused: true,
          });

          if (win?.id !== undefined) {
            const attached = await sessionStore.attachWindowId(request.requestId, win.id);
            if (!attached.stillPending) {
              chrome.windows.remove(win.id).catch(() => {});
            }
          }

          const outcome = await decisionPromise;
          sendResponse({ status: 'DECIDED', ...outcome });
        } catch {
          await sessionStore.cancelPending({
            requestId:message.requestId, senderOrigin:verifiedOrigin, tabId:sender.tab?.id,
            frameId:sender.frameId, documentId:sender.documentId, reason:'Inspection interrupted.',
          }).catch(() => {});
          console.error('[Approval Lens] Inspection failed (fail-closed).');
          sendResponse({
            status: 'DECIDED',
            decision: 'BLOCK',
            reason: 'Internal inspection error (fail-closed).',
          });
        } finally {
          stormLimiter.release(message.requestId);
        }
      })();
      return true;
    }

    if (message.type === 'AWAIT_PENDING_DECISION') {
      const verifiedOrigin =
        sender.origin || parseOriginSafe(sender.url) || 'unknown-origin';
      const reacquired = stormLimiter.tryAcquire(verifiedOrigin, message.requestId);

      void (async () => {
        try {
          const outcome = await sessionStore.awaitDecision({
            requestId: message.requestId,
            senderOrigin: verifiedOrigin,
            tabId: sender.tab?.id,
            frameId: sender.frameId, documentId: sender.documentId,
            isWindowOpen: async (winId) => {
              const w = await chrome.windows.get(winId).catch(() => null);
              return Boolean(w);
            },
          });
          sendResponse({ status: 'DECIDED', ...outcome });
        } catch {
          sendResponse({
            status: 'DECIDED',
            decision: 'BLOCK',
            reason: 'Failed to recover inspection session (fail-closed).',
          });
        } finally {
          if (reacquired.allowed) {
            stormLimiter.release(message.requestId);
          }
        }
      })();
      return true;
    }

    if (message.type === 'CANCEL_INSPECTION') {
      const verifiedOrigin =
        sender.origin || parseOriginSafe(sender.url) || 'unknown-origin';
      void (async () => {
        const cancelled = await sessionStore.cancelPending({
          requestId: message.requestId,
          senderOrigin: verifiedOrigin,
          tabId: sender.tab?.id,
          frameId: sender.frameId, documentId: sender.documentId,
          reason:
            'Review interrupted because wallet account, network, or connection changed.',
        });
        if (cancelled.cancelled) {
          stormLimiter.release(message.requestId);
          await chrome.storage.session
            .set({ [`${INTERRUPTED_PREFIX}${message.requestId}`]: Date.now() + INSPECTION_TTL_MS })
            .catch(() => {});
          for (const port of activeReviewPorts) {
            try {
              port.postMessage({
                type: 'INSPECTION_INTERRUPTED',
                requestId: message.requestId,
              });
            } catch {
              // Ignore disconnected ports
            }
          }

        }
        sendResponse({ ok: cancelled.cancelled });
      })();
      return true;
    }

    if (message.type === 'GET_PENDING_INSPECTION') {
      if (
        !isPrivilegedExtensionPageSender(sender, chrome.runtime.id, {
          requiredPath: '/review.html',
          requiredRequestId: message.requestId,
        })
      ) {
        sendResponse({ result: null });
        return false;
      }
      const interruptedKey = `${INTERRUPTED_PREFIX}${message.requestId}`;
      void Promise.all([
        sessionStore.getPendingResult(message.requestId),
        getSettings(),
        chrome.storage.session.get(interruptedKey),
      ]).then(([result, settings, interruptedStored]) => {
        sendResponse({
          result,
          settings: screenSettings(settings, false),
          interrupted: Number(interruptedStored[interruptedKey]) > Date.now(),
        });
      }).catch(() => sendResponse({result:null}));
      return true;
    }

    const popup = isPrivilegedExtensionPageSender(sender, chrome.runtime.id, {requiredPath:'/popup.html'});
    const respondSettings = (res: Awaited<ReturnType<typeof saveSettings>>) =>
      sendResponse(res.ok ? {ok:true,settings:screenSettings(res.settings,popup)} : res);

    if (message.type === 'ACKNOWLEDGE_BETA') {
      if (
        !isPrivilegedExtensionPageSender(
          sender,
          chrome.runtime.id,
          message.requestId !== undefined
            ? { requiredPath: '/review.html', requiredRequestId: message.requestId }
            : undefined,
        )
      ) {
        sendResponse({ ok: false, error: 'Unauthorized sender' });
        return false;
      }
      void saveSettings({ betaAcknowledged: true }).then(respondSettings, () => sendResponse({ok:false}));
      return true;
    }

    if (message.type === 'SUBMIT_DECISION') {
      // Strictly accept user decisions ONLY from the matching review.html?id=<requestId> extension page
      if (
        !isPrivilegedExtensionPageSender(sender, chrome.runtime.id, {
          requiredPath: '/review.html',
          requiredRequestId: message.requestId,
        })
      ) {
        sendResponse({ ok: false, error: 'Unauthorized sender' });
        return false;
      }
      const normalizedDecision: UserDecision =
        message.decision === 'ALLOW' ? 'ALLOW' : 'BLOCK';

      void (async () => {
        if (RESTRICTED_BETA && normalizedDecision === 'ALLOW') {
          const settings = await getSettings();
          if (!settings.betaAcknowledged) {
            sendResponse({
              ok: false,
              error: 'Disposable Sepolia test-wallet acknowledgment required.',
            });
            return;
          }
        }
        if (MAINNET_RELEASE && normalizedDecision === 'ALLOW') {
          const settings = await getSettings();
          if (!settings.mainnetOnboardingCompleted) {
            sendResponse({
              ok: false,
              error: 'Mainnet risk-scope onboarding acknowledgment required.',
            });
            return;
          }
        }

        const resolved = await sessionStore.resolveDecision(
          message.requestId,
          normalizedDecision,
        );
        stormLimiter.release(message.requestId);
        const winIdToClose = resolved?.windowId ?? sender.tab?.windowId;
        if (
          winIdToClose !== undefined &&
          (normalizedDecision === 'BLOCK' || Boolean(resolved && !resolved.alreadyResolved))
        ) {
          setTimeout(() => {
            chrome.windows.remove(winIdToClose).catch(() => {});
          }, 60);
        }
        sendResponse({
          ok: Boolean(resolved && resolved.decision === normalizedDecision),
        });
      })().catch(() => sendResponse({ok:false}));
      return true;
    }

    if (message.type==='FOCUS_REVIEW') {
      if (!isPrivilegedExtensionPageSender(sender,chrome.runtime.id,{requiredPath:'/popup.html'})) {
        sendResponse({ok:false});
        return false;
      }
      void (async()=>{
        const session=await sessionStore.pending(message.requestId);
        if (session?.windowId===undefined) return false;
        const win=await chrome.windows.get(session.windowId,{populate:true});
        const expected=chrome.runtime.getURL('review.html?id='+encodeURIComponent(message.requestId));
        if (!win.tabs?.some(tab=>tab.url===expected)) return false;
        await chrome.windows.update(session.windowId,{focused:true});
        return true;
      })().then(ok=>sendResponse({ok}),()=>sendResponse({ok:false}));
      return true;
    }

    if (message.type === 'GET_STATE') {
      if (!popup) {
        sendResponse({});
        return false;
      }
      void sessionStore.listPending().then(async pending=>{
        const [settings,history]=await Promise.all([getSettings(),getHistory()]);
        sendResponse({ settings:screenSettings(settings,true), history, pending });
      }).catch(() => sendResponse({}));
      return true;
    }

    if (message.type === 'UPDATE_SETTINGS') {
      if (!isPrivilegedExtensionPageSender(sender, chrome.runtime.id)) {
        sendResponse({ ok: false });
        return false;
      }
      const allowed = ['theme', 'locale', 'mainnetOnboardingCompleted'];
      if (popup) allowed.push('customRpcUrl','enabled','rpcEnrichmentEnabled','abiLookupEnabled');
      const patch = message.settings;
      if (!patch || typeof patch !== 'object' || Object.entries(patch).some(([key,value]) =>
        !allowed.includes(key) || (key === 'theme' ? typeof value !== 'string' || !['light','dark','system'].includes(value) :
          key === 'locale' ? typeof value !== 'string' || !['en','pt-BR','es'].includes(value) :
          key === 'customRpcUrl' ? typeof value !== 'string' : typeof value !== 'boolean'))) {
        sendResponse({ok:false});
        return false;
      }
      void saveSettings(patch).then(respondSettings, () => sendResponse({ok:false}));
      return true;
    }

    if (message.type === 'CLEAR_HISTORY') {
      if (!popup) {
        sendResponse({ ok: false });
        return false;
      }
      void sessionStore.sweep().then(() => updateHistory()).then(
        () => sendResponse({ok:true}), () => sendResponse({ok:false}));
      return true;
    }

    return false;
  },
);
