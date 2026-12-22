import type { ReviewResolution } from '../core/types';
import type { InspectionResult, InterceptedMethod, UserDecision } from '../core/types';
import { withinSepoliaPolicy } from '../core/networkPolicy';
import { INSPECTION_TTL_MS, hashRpcPayload } from '../shared/protocol';

export interface PopupStormLimiterOptions {
  maxConcurrentPerOrigin?: number;
  maxConcurrentGlobal?: number;
  maxRequestsPerWindow?: number;
  windowMs?: number;
}

export class PopupStormLimiter {
  private readonly maxConcurrentPerOrigin: number;
  private readonly maxConcurrentGlobal: number;
  private readonly maxRequestsPerWindow: number;
  private readonly windowMs: number;

  private readonly activeById = new Map<string, string>();
  private readonly activeCountByOrigin = new Map<string, number>();
  private readonly recentTimestampsByOrigin = new Map<string, number[]>();

  constructor(opts: PopupStormLimiterOptions = {}) {
    this.maxConcurrentPerOrigin = opts.maxConcurrentPerOrigin ?? 1;
    this.maxConcurrentGlobal = opts.maxConcurrentGlobal ?? 3;
    this.maxRequestsPerWindow = opts.maxRequestsPerWindow ?? 8;
    this.windowMs = opts.windowMs ?? 5_000;
  }

  /**
   * Synchronously reserves an inspection slot BEFORE any async work (`await`)
   * so parallel `Promise.all` floods cannot race past the concurrency limit.
   */
  tryAcquire(
    origin: string,
    requestId: string,
    nowMs = Date.now(),
  ): { allowed: true } | { allowed: false; reason: string } {
    if (!requestId || this.activeById.has(requestId)) {
      return {
        allowed: false,
        reason: 'Duplicate or invalid inspection requestId rejected.',
      };
    }

    const activeForOrigin = this.activeCountByOrigin.get(origin) ?? 0;
    if (activeForOrigin >= this.maxConcurrentPerOrigin) {
      return {
        allowed: false,
        reason:
          'Another wallet request from this site is already awaiting review (popup-storm protection).',
      };
    }

    if (this.activeById.size >= this.maxConcurrentGlobal) {
      return {
        allowed: false,
        reason: 'Too many concurrent wallet inspection requests (popup-storm protection).',
      };
    }

    const cutoff = nowMs - this.windowMs;
    const recent = (this.recentTimestampsByOrigin.get(origin) ?? []).filter((t) => t > cutoff);
    if (recent.length >= this.maxRequestsPerWindow) {
      this.recentTimestampsByOrigin.set(origin, recent);
      return {
        allowed: false,
        reason:
          'Rapid wallet request burst throttled for this origin (popup-storm rate protection).',
      };
    }

    recent.push(nowMs);
    this.recentTimestampsByOrigin.set(origin, recent);
    this.activeById.set(requestId, origin);
    this.activeCountByOrigin.set(origin, activeForOrigin + 1);
    return { allowed: true };
  }

  release(requestId: string): void {
    const origin = this.activeById.get(requestId);
    if (origin === undefined) return;
    this.activeById.delete(requestId);
    const prev = this.activeCountByOrigin.get(origin) ?? 0;
    if (prev <= 1) {
      this.activeCountByOrigin.delete(origin);
    } else {
      this.activeCountByOrigin.set(origin, prev - 1);
    }
  }
}

export async function verifyBridgePayloadHash(
  method: InterceptedMethod | string,
  params: unknown[],
  claimedHash: string,
): Promise<{ ok: boolean; verifiedHash: string }> {
  const verifiedHash = await hashRpcPayload(method, params);
  const ok =
    typeof claimedHash === 'string' &&
    claimedHash.length === 64 &&
    claimedHash.toLowerCase() === verifiedHash.toLowerCase();
  return { ok, verifiedHash };
}

export interface SessionStorageLike {
  get(key: string): Promise<Record<string, unknown>>;
  getAll(): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

export interface StoredPendingSession {
  status: 'PENDING';
  result: InspectionResult;
  payloadHash: string;
  senderOrigin: string;
  tabId?: number;
  windowId?: number;
  frameId?: number;
  documentId?: string;
  createdAtMs: number;
}

export interface DecisionOutcome {
  decision: UserDecision;
  reason?: string;
  payloadHash?: string;
}

interface Recovery extends DecisionOutcome {
  status: 'RESOLVED';
  senderOrigin: string;
  tabId?: number;
  frameId?: number;
  documentId?: string;
  createdAtMs: number;
}

type Session = StoredPendingSession | Recovery;
type Client = Pick<StoredPendingSession, 'senderOrigin'|'tabId'|'frameId'|'documentId'>;

function matches(session: Session, client: Client) {
  return session.senderOrigin === client.senderOrigin && session.tabId === client.tabId &&
    session.frameId === client.frameId && session.documentId === client.documentId;
}

export const INTERRUPTED_PREFIX = 'interrupted:';
const PENDING_KEY_PREFIX = 'pending:';
const EXPIRED = 'Inspection expired. Start a new request.';

function fresh(session: Session, now: number): boolean {
  const age = now - session.createdAtMs;
  return age >= 0 && age < INSPECTION_TTL_MS;
}

export function isPrivilegedExtensionPageSender(
  sender: chrome.runtime.MessageSender,
  extensionId: string,
  options: { requiredPath?: string; requiredRequestId?: string } = {},
): boolean {
  const origin = 'chrome-extension://' + extensionId;
  if (sender.id !== extensionId || sender.origin !== origin || !sender.url ||
      (sender.frameId !== undefined && sender.frameId !== 0)) return false;
  try {
    const url = new URL(sender.url);
    if (url.protocol !== 'chrome-extension:' || url.host !== extensionId ||
        url.username || url.password || !['/popup.html', '/review.html'].includes(url.pathname)) return false;
    if (options.requiredPath && url.pathname !== options.requiredPath) return false;
    if (options.requiredRequestId !== undefined) {
      const ids = url.searchParams.getAll('id');
      return url.pathname === '/review.html' && ids.length === 1 &&
        !!ids[0] && ids[0] === options.requiredRequestId;
    }
    return true;
  } catch {
    return false;
  }
}

export class PendingSessionStore {
  private readonly storage: SessionStorageLike;
  private readonly waiters = new Map<string, (outcome: DecisionOutcome) => void>();

  constructor(storage: SessionStorageLike, private readonly restricted = false,
    private readonly onResolved?: (id:string,result:InspectionResult,decision:UserDecision,resolution:ReviewResolution)=>Promise<void>) {
    this.storage = storage;
  }

  private key(requestId: string): string {
    return `${PENDING_KEY_PREFIX}${requestId}`;
  }

  // Serialize storage transitions per ID. Never hold the lock while waiting for user input.
  private readonly writes = new Map<string, Promise<void>>();
  private async transition<T>(id: string, operation: () => Promise<T>): Promise<T> {
    const previous = this.writes.get(id) ?? Promise.resolve();
    const next = previous.then(operation);
    const done = next.then(() => {}, () => {});
    this.writes.set(id, done);
    try { return await next; }
    finally { if (this.writes.get(id) === done) this.writes.delete(id); }
  }

  async createPending(params: {
    requestId: string;
    result: InspectionResult;
    payloadHash: string;
    senderOrigin: string;
    tabId?: number;
    frameId?: number;
    documentId?: string;
    windowId?: number;
    nowMs?: number;
  }): Promise<void> {
    const session: StoredPendingSession = {
      status: 'PENDING',
      result: params.result,
      payloadHash: params.payloadHash,
      senderOrigin: params.senderOrigin,
      tabId: params.tabId,
      frameId: params.frameId,
      documentId: params.documentId,
      windowId: params.windowId,
      createdAtMs: params.nowMs ?? Date.now(),
    };
    await this.transition(params.requestId, async () => {
      const key = this.key(params.requestId);
      if ((await this.storage.get(key))[key]) throw new Error('Duplicate inspection');
      await this.storage.set({ [key]: session });
    });
  }

  async attachWindowId(requestId: string, windowId: number): Promise<{ stillPending: boolean }> {
    return this.transition(requestId, () => this.attach(requestId, windowId));
  }

  private async attach(requestId: string, windowId: number) {
    const k = this.key(requestId);
    const stored = await this.storage.get(k);
    const session = stored[k] as StoredPendingSession | undefined;
    if (!session || session.status !== 'PENDING') {
      return { stillPending: false };
    }
    session.windowId = windowId;
    await this.storage.set({ [k]: session });
    return { stillPending: true };
  }

  private policyBlocked(session: StoredPendingSession): boolean {
    return !!session.result.blockedByNetworkPolicy ||
      (this.restricted && !withinSepoliaPolicy(session.result.request));
  }

  async pending(requestId: string, nowMs?: number): Promise<StoredPendingSession | null> {
    const k = this.key(requestId);
    const session = (await this.storage.get(k))[k] as StoredPendingSession | undefined;
    if (!session || session.status !== 'PENDING') return null;
    const now = nowMs ?? Date.now();
    if (!fresh(session, now)) {
      await this.resolveDecision(requestId, 'BLOCK', EXPIRED, now);
      return null;
    }
    return session;
  }

  async sweep(now = Date.now()): Promise<void> {
    const all = await this.storage.getAll();
    for (const [key, raw] of Object.entries(all)) {
      if (key.startsWith(INTERRUPTED_PREFIX)) {
        if (typeof raw !== 'number' || !Number.isFinite(raw) || raw <= now || raw > now + INSPECTION_TTL_MS)
          await this.storage.remove(key);
        continue;
      }
      if (!key.startsWith(PENDING_KEY_PREFIX)) continue;
      const id = key.slice(PENDING_KEY_PREFIX.length);
      await this.transition(id, async () => {
        const current = (await this.storage.get(key))[key] as Session | undefined;
        if (!current) return;
        if (!fresh(current, now)) {
          // A new request can appear between the scan and this read.
          if (current.createdAtMs > now && current.createdAtMs <= Date.now()) return;
          if (current.status === 'PENDING') await this.finish(id, 'BLOCK', EXPIRED, now);
          else await this.storage.remove(key);
        } else if (current.status === 'RESOLVED' && 'result' in current) {
          // Pre-upgrade sessions lack document binding. Never replay their approval.
          await this.storage.remove(key);
        }
      });
    }
  }

  async listPending() {
    await this.sweep();
    const sessions=await this.storage.getAll();
    const items:{requestId:string;origin:string;expiresAt:number}[]=[];
    for(const [key,raw] of Object.entries(sessions)){
      if (!key.startsWith(PENDING_KEY_PREFIX) || (raw as StoredPendingSession)?.status!=='PENDING') continue;
      const requestId=key.slice(PENDING_KEY_PREFIX.length);
      const session=await this.pending(requestId);
      if (session?.windowId!==undefined) items.push({requestId,origin:session.senderOrigin,
        expiresAt:session.createdAtMs+INSPECTION_TTL_MS});
    }
    return items;
  }

  async getPendingResult(requestId: string, nowMs?: number): Promise<InspectionResult | null> {
    return (await this.pending(requestId, nowMs))?.result ?? null;
  }

  waitInMemory(requestId: string, remainingMs = INSPECTION_TTL_MS): Promise<DecisionOutcome> {
    return new Promise<DecisionOutcome>((resolve) => {
      if (this.waiters.has(requestId)) {
        resolve({decision:'BLOCK', reason:'Inspection already claimed (fail-closed).'});
        return;
      }
      const timer = setTimeout(() => {
        void this.resolveDecision(requestId, 'BLOCK', EXPIRED)
          .catch(() => {}).finally(() => resolve({ decision: 'BLOCK', reason: EXPIRED }));
      }, Math.max(0, remainingMs));
      this.waiters.set(requestId, outcome => {
        clearTimeout(timer);
        resolve(outcome);
      });
    });
  }

  /**
   * Used both during live service-worker execution and when a content script re-attaches
   * after Chrome terminates and cold-restarts the MV3 service worker mid-review.
   */
  async awaitDecision(params: {
    requestId: string;
    senderOrigin: string;
    tabId?: number;
    frameId?: number;
    documentId?: string;
    isWindowOpen: (windowId: number) => Promise<boolean>;
    nowMs?: number;
  }): Promise<DecisionOutcome> {
    const id = params.requestId;
    const k = this.key(id);
    const blocked = (reason:string): DecisionOutcome => ({decision:'BLOCK',reason});
    const state = await this.transition(id, async () => {
      const session = (await this.storage.get(k))[k] as Session | undefined;
      if (!session || !matches(session, params)) {
        return {outcome: blocked('Unauthorized or missing inspection session (fail-closed).')};
      }
      const now = params.nowMs ?? Date.now();
      if (!fresh(session, now)) {
        if (session.status === 'PENDING') await this.finish(id, 'BLOCK', EXPIRED, now);
        else await this.storage.remove(k);
        return {outcome: blocked(EXPIRED)};
      }
      if (session.status === 'RESOLVED') {
        await this.storage.remove(k);
        if ('result' in session) return {outcome: blocked(EXPIRED)};
        const outcome: DecisionOutcome = session.decision === 'ALLOW' && session.payloadHash
          ? {decision:'ALLOW', payloadHash:session.payloadHash}
          : blocked(session.reason ?? 'Blocked by Approval Lens.');
        return {outcome};
      }
      if (session.status !== 'PENDING' || this.waiters.has(id))
        return {outcome: blocked('Inspection already claimed (fail-closed).')};
      return {windowId:session.windowId, waiter:this.waitInMemory(id,
        session.createdAtMs + INSPECTION_TTL_MS - now)};
    });
    if (state.outcome) return state.outcome;
    if (state.windowId !== undefined && !await params.isWindowOpen(state.windowId).catch(()=>false)) {
      await this.resolveDecision(id, 'BLOCK', 'Review window closed without approval (fail-closed).', params.nowMs);
    }
    return state.waiter!;
  }

  async resolveDecision(requestId:string,decision:UserDecision,customReason?:string,nowMs?:number) {
    return this.transition(requestId, () => this.finish(requestId,decision,customReason,nowMs));
  }

  private async finish(
    requestId: string,
    decision: UserDecision,
    customReason?: string,
    nowMs?: number,
  ): Promise<{
    decision: UserDecision;
    result: InspectionResult;
    windowId?: number;
    payloadHash: string;
    alreadyResolved: boolean;
  } | null> {
    const k = this.key(requestId);
    const stored = await this.storage.get(k);
    const session = stored[k] as StoredPendingSession | undefined;
    if (!session || session.status !== 'PENDING') return null;

    let resolution:ReviewResolution = customReason===EXPIRED?'expired':
      customReason?.startsWith('Review window closed')?'closed':customReason?'interrupted':'explicit';
    if (!fresh(session, nowMs ?? Date.now())) {
      resolution='expired';
      decision = 'BLOCK';
      customReason = EXPIRED;
    } else if (this.policyBlocked(session)) {
      if (decision==='ALLOW') resolution='policy';
      decision = 'BLOCK';
      customReason = 'Closed beta only supports Sepolia requests.';
    }
    const reason =
      customReason ?? (decision === 'ALLOW' ? undefined : 'Blocked by user in Approval Lens.');
    const outcome: DecisionOutcome = {
      decision,
      reason,
      payloadHash: decision === 'ALLOW' ? session.payloadHash : undefined,
    };

    const waiter = this.waiters.get(requestId);
    this.waiters.delete(requestId);

    if (waiter || resolution === 'expired') {
      try {
        await this.storage.remove(k);
      } catch (error) {
        waiter?.({decision:'BLOCK', reason:'Session cleanup failed.'});
        throw error;
      }
      waiter?.(outcome);
    } else {
      // Persist only the already policy-checked decision until its original deadline.
      const recovery: Recovery = {
        status:'RESOLVED', senderOrigin:session.senderOrigin, tabId:session.tabId,
        frameId:session.frameId, documentId:session.documentId, createdAtMs:session.createdAtMs,
        ...outcome,
      };
      await this.storage.set({[k]:recovery});
    }

    await this.onResolved?.(requestId,session.result,decision,resolution);
    return {
      result: session.result,
      windowId: session.windowId,
      payloadHash: session.payloadHash,
      decision,
      alreadyResolved: false,
    };
  }

  async cancelPending(params: {
    requestId: string;
    senderOrigin: string;
    tabId?: number;
    frameId?: number;
    documentId?: string;
    reason?: string;
    nowMs?: number;
  }): Promise<{
    cancelled: boolean;
    result?: InspectionResult;
    windowId?: number;
  }> {
    const k = this.key(params.requestId);
    const session = (await this.storage.get(k))[k] as StoredPendingSession | undefined;
    if (!session || session.status !== 'PENDING') {
      return { cancelled: false };
    }
    if (!matches(session, params)) {
      return { cancelled: false };
    }
    const res = await this.resolveDecision(
      params.requestId,
      'BLOCK',
      params.reason ?? 'Review interrupted because wallet context changed (fail-closed).',
      params.nowMs,
    );
    return {
      cancelled: Boolean(res && !res.alreadyResolved),
      result: res?.result,
      windowId: res?.windowId,
    };
  }

  async handleWindowRemoved(
    closedWindowId: number,
    nowMs?: number,
  ): Promise<
    Array<{
      requestId: string;
      result: InspectionResult;
    }>
  > {
    const all = await this.storage.getAll();
    const closed: Array<{ requestId: string; result: InspectionResult }> = [];

    for (const [k, rawVal] of Object.entries(all)) {
      if (!k.startsWith(PENDING_KEY_PREFIX)) continue;
      const session = rawVal as StoredPendingSession | undefined;
      if (session && session.status === 'PENDING' && session.windowId === closedWindowId) {
        const requestId = k.slice(PENDING_KEY_PREFIX.length);
        const res = await this.resolveDecision(
          requestId,
          'BLOCK',
          'Review window closed without approval (fail-closed).',
          nowMs,
        );
        if (res && !res.alreadyResolved) {
          closed.push({ requestId, result: res.result });
        }
      }
    }

    return closed;
  }
}
