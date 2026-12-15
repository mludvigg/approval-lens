import {
  BRIDGE_BOOT_ATTR,
  BRIDGE_INIT_TYPE,
  CHANNEL,
  isInterceptedMethod,
  MAX_IPC_PAYLOAD_CHARS,
  type BackgroundMessage,
  type ContentDecisionMessage,
  type InpageCancelMessage,
  type InpageInspectMessage,
} from '../shared/protocol';
import type { UserDecision } from '../core/types';

interface BackgroundDecisionResponse {
  status?: 'DECIDED';
  decision?: UserDecision;
  payloadHash?: string;
  reason?: string;
}

function generateBootstrapSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function sendRuntimeMessageSafe(
  msg: BackgroundMessage,
): Promise<BackgroundDecisionResponse | null> {
  try {
    const resp = (await chrome.runtime.sendMessage(msg)) as
      | BackgroundDecisionResponse
      | undefined;
    if (resp && resp.status === 'DECIDED' && (resp.decision === 'ALLOW' || resp.decision === 'BLOCK')) {
      return resp;
    }
    return null;
  } catch {
    return null;
  }
}

async function requestBackgroundDecisionWithRecovery(
  bgMessage: Extract<BackgroundMessage, { type: 'INSPECT_REQUEST' }>,
): Promise<BackgroundDecisionResponse> {
  const initial = await sendRuntimeMessageSafe(bgMessage);
  if (initial) return initial;

  // MV3 service worker may have been forcefully terminated while review.html was open.
  // Re-attach to the cold-restarted worker using chrome.storage.session pending state.
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await sleep(150);
    const recovered = await sendRuntimeMessageSafe({
      type: 'AWAIT_PENDING_DECISION',
      requestId: bgMessage.requestId,
    });
    if (recovered) return recovered;
  }

  return {
    status: 'DECIDED',
    decision: 'BLOCK',
    reason: 'Approval Lens background service was unavailable (fail-closed).',
  };
}

function initPrivateMessageChannelBridge(): void {
  const rootEl = document.documentElement;
  if (!rootEl) return;

  // Exchange one-time 256-bit bootstrap secret with document_start MAIN-world script
  // and immediately erase the attribute from the DOM before any page <script> parses.
  let bootSecret = rootEl.getAttribute(BRIDGE_BOOT_ATTR);
  if (bootSecret) {
    rootEl.removeAttribute(BRIDGE_BOOT_ATTR);
  } else {
    bootSecret = generateBootstrapSecret();
    rootEl.setAttribute(BRIDGE_BOOT_ATTR, bootSecret);
    setTimeout(() => {
      rootEl.removeAttribute(BRIDGE_BOOT_ATTR);
    }, 0);
  }

  const channel = new MessageChannel();
  const contentPort = channel.port1;

  const replyOverPrivatePort = (
    requestId: string,
    decision: UserDecision,
    payloadHash?: string,
    reason?: string,
  ) => {
    const msg: ContentDecisionMessage = {
      channel: CHANNEL,
      direction: 'TO_INPAGE',
      type: 'INSPECT_DECISION',
      requestId,
      decision,
      payloadHash,
      reason,
    };
    contentPort.postMessage(msg);
  };

  contentPort.onmessage = (event: MessageEvent) => {
    const data = event.data as Partial<InpageInspectMessage | InpageCancelMessage> | null;
    if (!data || data.channel !== CHANNEL || data.direction !== 'TO_CONTENT') {
      return;
    }

    if (data.type === 'CANCEL_INSPECTION') {
      if (typeof data.requestId === 'string' && /^[0-9a-f]{16,64}$/i.test(data.requestId)) {
        void chrome.runtime
          .sendMessage({
            type: 'CANCEL_INSPECTION',
            requestId: data.requestId,
          } satisfies BackgroundMessage)
          .catch(() => {});
      }
      return;
    }

    if (data.type !== 'INSPECT_REQUEST') {
      return;
    }

    if (
      typeof data.requestId !== 'string' ||
      !/^[0-9a-f]{16,64}$/i.test(data.requestId) ||
      typeof data.expiresAt !== 'number' ||
      !Number.isFinite(data.expiresAt) ||
      !isInterceptedMethod(data.method) ||
      !Array.isArray(data.params) ||
      typeof data.payloadHash !== 'string' ||
      data.payloadHash.length !== 64
    ) {
      return;
    }

    const requestId = data.requestId;

    let serializedLen = 0;
    try {
      serializedLen = JSON.stringify(data.params).length;
    } catch {
      replyOverPrivatePort(requestId, 'BLOCK', undefined, 'Unserializable RPC payload (fail-closed).');
      return;
    }
    if (serializedLen > MAX_IPC_PAYLOAD_CHARS) {
      replyOverPrivatePort(
        requestId,
        'BLOCK',
        undefined,
        'Oversized RPC payload blocked (DoS protection).',
      );
      return;
    }

    const bgMessage: Extract<BackgroundMessage, { type: 'INSPECT_REQUEST' }> = {
      type: 'INSPECT_REQUEST',
      expiresAt: data.expiresAt,
      requestId,
      method: data.method,
      params: data.params,
      payloadHash: data.payloadHash,
      walletName: typeof data.walletName === 'string' ? data.walletName.slice(0, 64) : undefined,
      chainIdHex: typeof data.chainIdHex === 'string' ? data.chainIdHex.slice(0, 20) : undefined,
      account:
        typeof data.account === 'string' && /^0x[0-9a-fA-F]{40}$/.test(data.account)
          ? data.account.toLowerCase()
          : undefined,
    };

    void requestBackgroundDecisionWithRecovery(bgMessage).then((response) => {
      if (response.decision === 'ALLOW' && response.payloadHash === data.payloadHash) {
        replyOverPrivatePort(requestId, 'ALLOW', response.payloadHash);
      } else {
        replyOverPrivatePort(
          requestId,
          'BLOCK',
          undefined,
          response.reason || 'Request blocked by Approval Lens.',
        );
      }
    });
  };

  contentPort.start();
  window.postMessage({ type: BRIDGE_INIT_TYPE, secret: bootSecret }, '*', [channel.port2]);
}

initPrivateMessageChannelBridge();
