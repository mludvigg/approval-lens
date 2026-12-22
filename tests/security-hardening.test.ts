import { describe, expect, it } from 'vitest';
import { analyzeRequest } from '../src/core/analyzer';
import { getLocalizedRequestHeader, localizeFinding } from '../src/core/i18n';
import { fetchOnChainContext, validateCustomRpcUrl } from '../src/core/rpc';
import type { InspectionRequest } from '../src/core/types';
import {
  isPrivilegedExtensionPageSender,
  PendingSessionStore,
  PopupStormLimiter,
  verifyBridgePayloadHash,
  type SessionStorageLike,
} from '../src/background/securityGuards';
import { hashRpcPayload } from '../src/shared/protocol';

const USER_ADDR = '0x1111111111111111111111111111111111111111';
const NEUTRAL_IMPL = '0x2222222222222222222222222222222222222222';
const MALICIOUS_DRAINER = '0xbad0000000000000000000000000000000000bad';
const MAINNET_USDC = '0xA0b86991c6218b36c1d19d4a2e9Eb0cE3606eB48';

function createMemorySessionStorage(): SessionStorageLike {
  const store = new Map<string, unknown>();
  return {
    async get(key: string) {
      return store.has(key) ? { [key]: structuredClone(store.get(key)) } : {};
    },
    async getAll() {
      const out: Record<string, unknown> = {};
      for (const [k, v] of store.entries()) {
        out[k] = structuredClone(v);
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) {
        store.set(k, structuredClone(v));
      }
    },
    async remove(key: string) {
      store.delete(key);
    },
  };
}

function buildReq(
  method: InspectionRequest['method'],
  params: unknown[],
  chainIdHex = '0xaa36a7',
): InspectionRequest {
  return {
    requestId: 'sec-test-req-0001',
    createdAt: '2026-12-08T16:00:00.000Z',
    method,
    params,
    payloadHash: '0'.repeat(64),
    origin: 'https://dapp.example.org',
    chainIdHex,
  };
}

describe('Step 1 Security Hardening — Regression Suite', () => {
  describe('Blocker 2: EIP-7702 authorizationList & type-0x04 EOA code delegation', () => {
    it('flags EIP-7702 eth_sendTransaction with empty data (0x) as CRITICAL EOA delegation instead of UNDERSTOOD 0-ETH transfer', async () => {
      const req = buildReq('eth_sendTransaction', [
        {
          from: USER_ADDR,
          to: USER_ADDR,
          value: '0x0',
          data: '0x',
          type: '0x4',
          authorizationList: [
            {
              chainId: '0xaa36a7',
              address: NEUTRAL_IMPL,
              nonce: '0x0',
            },
          ],
        },
      ]);

      const res = await analyzeRequest(req);

      expect(res.verdict).toBe('HIGH_RISK');
      expect(res.decoded.kind).toBe('EIP7702_AUTHORIZATION');
      expect(res.findings.some((f) => f.id === 'EIP7702_EOA_DELEGATION' && f.severity === 'CRITICAL')).toBe(
        true,
      );

      // Verify EN / PT-BR / ES localization coverage
      const delegationFinding = res.findings.find((f) => f.id === 'EIP7702_EOA_DELEGATION')!;
      for (const locale of ['en', 'pt-BR', 'es'] as const) {
        const header = getLocalizedRequestHeader(res.decoded, 'dapp.example.org', locale);
        const loc = localizeFinding(delegationFinding, locale);
        expect(header.title.length).toBeGreaterThan(5);
        expect(loc.title.length).toBeGreaterThan(5);
      }
    });

    it('detects malicious delegated contract AND cross-chain replayable chainId=0 wildcard in EIP-7702 authorizationList', async () => {
      const req = buildReq('eth_sendTransaction', [
        {
          from: USER_ADDR,
          to: USER_ADDR,
          value: '0x0',
          data: '0x',
          type: '0x04',
          authorizationList: [
            {
              chainId: '0x0',
              address: MALICIOUS_DRAINER,
              nonce: '0x1',
            },
          ],
        },
      ]);

      const res = await analyzeRequest(req);

      expect(res.verdict).toBe('KNOWN_MALICIOUS');
      expect(res.findings.some((f) => f.id === 'KNOWN_MALICIOUS_ADDRESS' && f.severity === 'CRITICAL')).toBe(
        true,
      );
      expect(res.findings.some((f) => f.id === 'EIP7702_EOA_DELEGATION' && f.severity === 'CRITICAL')).toBe(
        true,
      );
      expect(
        res.findings.some((f) => f.id === 'EIP7702_CROSS_CHAIN_ZERO_ID' && f.severity === 'CRITICAL'),
      ).toBe(true);
    });

    it('detects EIP-7702 authorization smuggled inside wallet_sendCalls batch or direct wallet_signAuthorization RPC', async () => {
      const batchReq = buildReq('wallet_sendCalls', [
        {
          version: '1.0',
          chainId: '0xaa36a7',
          from: USER_ADDR,
          calls: [
            { to: USER_ADDR, value: '0x0', data: '0x' },
            {
              to: USER_ADDR,
              value: '0x0',
              data: '0x',
              authorizationList: [{ chainId: 0, contractAddress: NEUTRAL_IMPL }],
            },
          ],
        },
      ]);

      const batchRes = await analyzeRequest(batchReq);
      expect(batchRes.verdict).toBe('HIGH_RISK');
      expect(batchRes.findings.some((f) => f.id === 'EIP7702_EOA_DELEGATION')).toBe(true);
      expect(batchRes.findings.some((f) => f.id === 'EIP7702_CROSS_CHAIN_ZERO_ID')).toBe(true);

      const directAuthReq = buildReq('wallet_signAuthorization' as InspectionRequest['method'], [
        { chainId: '0x1', contractAddress: NEUTRAL_IMPL, nonce: 0 },
      ]);
      const directRes = await analyzeRequest(directAuthReq);
      expect(directRes.verdict).toBe('HIGH_RISK');
      expect(directRes.findings.some((f) => f.id === 'EIP7702_EOA_DELEGATION')).toBe(true);
    });
  });

  describe('Blocker 4: Popup-storm DoS synchronous reservation & burst rate limiting', () => {
    it('synchronously blocks parallel concurrent requests from the same origin before any async await', () => {
      const limiter = new PopupStormLimiter({
        maxConcurrentPerOrigin: 1,
        maxConcurrentGlobal: 3,
        maxRequestsPerWindow: 6,
        windowMs: 5_000,
      });

      const first = limiter.tryAcquire('https://evil.dapp', 'req-1', 1_000);
      expect(first.allowed).toBe(true);

      // Parallel burst while req-1 is still in-flight (pre-window-create)
      const second = limiter.tryAcquire('https://evil.dapp', 'req-2', 1_001);
      expect(second.allowed).toBe(false);
      if (!second.allowed) {
        expect(second.reason).toMatch(/popup-storm|concurrent/i);
      }

      // Duplicate requestId must also be rejected even on another origin
      const dup = limiter.tryAcquire('https://other.dapp', 'req-1', 1_002);
      expect(dup.allowed).toBe(false);

      // Different origins up to global cap (3) are permitted
      expect(limiter.tryAcquire('https://dapp-two.org', 'req-3', 1_003).allowed).toBe(true);
      expect(limiter.tryAcquire('https://dapp-three.org', 'req-4', 1_004).allowed).toBe(true);
      expect(limiter.tryAcquire('https://dapp-four.org', 'req-5', 1_005).allowed).toBe(false);

      // Releasing req-1 allows next legitimate request on https://evil.dapp
      limiter.release('req-1');
      expect(limiter.tryAcquire('https://evil.dapp', 'req-6', 1_500).allowed).toBe(true);
      limiter.release('req-6');
    });

    it('throttles tight sequential while(true) retry loops from a single origin within the sliding window', () => {
      const limiter = new PopupStormLimiter({
        maxConcurrentPerOrigin: 1,
        maxConcurrentGlobal: 3,
        maxRequestsPerWindow: 4,
        windowMs: 5_000,
      });

      for (let i = 1; i <= 4; i += 1) {
        const acq = limiter.tryAcquire('https://loop.dapp', `loop-${i}`, 1_000 + i * 10);
        expect(acq.allowed).toBe(true);
        limiter.release(`loop-${i}`);
      }

      // 5th rapid request within 5s must be auto-blocked without spawning another OS window
      const fifth = limiter.tryAcquire('https://loop.dapp', 'loop-5', 1_100);
      expect(fifth.allowed).toBe(false);
      if (!fifth.allowed) {
        expect(fifth.reason).toMatch(/rate|popup-storm/i);
      }

      // After sliding window expires (> 5,000 ms later), normal operation resumes
      const afterCooldown = limiter.tryAcquire('https://loop.dapp', 'loop-6', 6_200);
      expect(afterCooldown.allowed).toBe(true);
    });
  });

  describe('Blocker 5: MV3 service worker termination & pending session recovery', () => {
    it('recovers ALLOW decision with verified payloadHash across a cold MV3 service worker restart', async () => {
      const sessionStorage = createMemorySessionStorage();
      const swInstance1 = new PendingSessionStore(sessionStorage);

      const sampleReq = buildReq('eth_sendTransaction', [{ to: NEUTRAL_IMPL, value: '0x1' }]);
      const sampleRes = await analyzeRequest(sampleReq);

      await swInstance1.createPending({
        requestId: 'sw-restart-allow-1',
        result: sampleRes,
        payloadHash: 'abcd'.repeat(16),
        senderOrigin: 'https://dapp.example.org',
        tabId: 42,
        windowId: 777,
        nowMs: 10_000,
      });

      // Simulate Chrome killing swInstance1 (in-memory pendingMap completely lost!)
      // Cold-start swInstance2 backed only by chrome.storage.session:
      const swInstance2 = new PendingSessionStore(sessionStorage);

      // Unauthorized tab or origin attempting to hijack requestId must be rejected fail-closed
      const hijackAttempt = await swInstance2.awaitDecision({
        requestId: 'sw-restart-allow-1',
        senderOrigin: 'https://attacker.org',
        tabId: 99,
        isWindowOpen: async () => true,
      });
      expect(hijackAttempt.decision).toBe('BLOCK');

      // Legitimate content script reconnects while review window 777 is still open
      const pendingDecisionPromise = swInstance2.awaitDecision({
        requestId: 'sw-restart-allow-1',
        senderOrigin: 'https://dapp.example.org',
        tabId: 42,
        isWindowOpen: async (winId) => winId === 777,
        nowMs: 12_000,
      });

      // User clicks "Proceed to wallet" in review.html after SW restart
      const resolved = await swInstance2.resolveDecision('sw-restart-allow-1', 'ALLOW', undefined, 12_000);
      expect(resolved?.windowId).toBe(777);

      const finalOutcome = await pendingDecisionPromise;
      expect(finalOutcome.decision).toBe('ALLOW');
      expect(finalOutcome.payloadHash).toBe('abcd'.repeat(16));
    });

    it('fails closed when review window closes during or after a cold MV3 service worker restart', async () => {
      const sessionStorage = createMemorySessionStorage();
      const sw1 = new PendingSessionStore(sessionStorage);
      const sampleRes = await analyzeRequest(
        buildReq('eth_sendTransaction', [{ to: NEUTRAL_IMPL, value: '0x1' }]),
      );

      // Case A: Window closed WHILE service worker was terminated
      await sw1.createPending({
        requestId: 'sw-dead-win-closed',
        result: sampleRes,
        payloadHash: '1111'.repeat(16),
        senderOrigin: 'https://dapp.example.org',
        tabId: 10,
        windowId: 501,
        nowMs: 20_000,
      });

      const sw2 = new PendingSessionStore(sessionStorage);
      const closedWhileDead = await sw2.awaitDecision({
        requestId: 'sw-dead-win-closed',
        senderOrigin: 'https://dapp.example.org',
        tabId: 10,
        isWindowOpen: async () => false,
        nowMs: 21_000,
      });
      expect(closedWhileDead.decision).toBe('BLOCK');
      expect(closedWhileDead.reason).toMatch(/closed|fail-closed/i);

      // Case B: chrome.windows.onRemoved fires on cold-restarted SW
      await sw1.createPending({
        requestId: 'sw-restart-onremoved',
        result: sampleRes,
        payloadHash: '2222'.repeat(16),
        senderOrigin: 'https://dapp.example.org',
        tabId: 11,
        windowId: 502,
        nowMs: 25_000,
      });

      const sw3 = new PendingSessionStore(sessionStorage);
      const waitPromise = sw3.awaitDecision({
        requestId: 'sw-restart-onremoved',
        senderOrigin: 'https://dapp.example.org',
        tabId: 11,
        isWindowOpen: async () => true,
        nowMs: 26_000,
      });

      await sw3.handleWindowRemoved(502);
      const afterClose = await waitPromise;
      expect(afterClose.decision).toBe('BLOCK');
    });
  });

  describe('Blocker 6: Trusted background payload hash verification', () => {
    it('recomputes canonical SHA-256 and rejects tampered or drifted claimed payloadHash', async () => {
      const params = [{ to: NEUTRAL_IMPL, value: '0x100' }];
      const honestHash = await hashRpcPayload('eth_sendTransaction', params);

      const okCheck = await verifyBridgePayloadHash('eth_sendTransaction', params, honestHash);
      expect(okCheck.ok).toBe(true);
      expect(okCheck.verifiedHash).toBe(honestHash);

      const tamperedParams = [{ to: MALICIOUS_DRAINER, value: '0x100' }];
      const badCheck = await verifyBridgePayloadHash(
        'eth_sendTransaction',
        tamperedParams,
        honestHash,
      );
      expect(badCheck.ok).toBe(false);
    });
  });

  describe('Blocker 7: Custom RPC URL validation & malformed external RPC responses', () => {
    it('enforces HTTPS-only and blocks SSRF, loopback, private LAN, cloud metadata, and credentialed URLs', () => {
      expect(validateCustomRpcUrl('')).toEqual({ valid: true, normalizedUrl: '' });
      expect(validateCustomRpcUrl('https://ethereum-sepolia-rpc.publicnode.com').valid).toBe(true);
      expect(validateCustomRpcUrl('https://rpc.benchmark.local').valid).toBe(true);

      const forbiddenUrls = [
        'http://ethereum-sepolia-rpc.publicnode.com', // cleartext HTTP MITM risk
        'http-not-a-valid-url',
        'javascript:alert(1)',
        'file:///etc/passwd',
        'https://user:secret@rpc.example.com', // embedded credentials / authority confusion
        'https://localhost:8545',
        'https://sub.localhost:8545',
        'https://127.0.0.1:8545',
        'https://0.0.0.0:8545',
        'https://10.0.0.5/rpc',
        'https://172.16.0.1/rpc',
        'https://172.31.255.254/rpc',
        'https://192.168.1.1/rpc',
        'https://169.254.169.254/latest/meta-data/', // AWS/GCP IMDSv1 SSRF
        'https://100.64.0.1/rpc',
        'https://[::1]:8545',
        'https://[fe80::1]/rpc',
        'https://[fd00::1]/rpc',
        'https://[::ffff:127.0.0.1]/rpc',
        'https://2130706433/', // integer-encoded 127.0.0.1
      ];

      for (const bad of forbiddenUrls) {
        const res = validateCustomRpcUrl(bad);
        expect(res.valid, `Expected ${bad} to be rejected`).toBe(false);
      }
    });

    it('refuses to call forbidden customRpcUrl and handles malformed eth_getCode, BiDi spoofing, and decimals tampering safely', async () => {
      let fetchCount = 0;
      const ssrfAttempt = await fetchOnChainContext({
        rpcEnabled: true,
        customRpcUrl: 'http://169.254.169.254/latest/meta-data/',
        chainId: undefined,
        spender: NEUTRAL_IMPL,
        fetchImpl: async () => {
          fetchCount += 1;
          return new Response('{}', { status: 200 });
        },
      });
      expect(fetchCount).toBe(0);
      expect(ssrfAttempt.networkLog.some((e) => e.status === 'error')).toBe(true);

      // Malformed non-hex eth_getCode ("error") must NOT mark an EOA spender as a smart contract!
      const malformedCodeCtx = await fetchOnChainContext({
        rpcEnabled: true,
        customRpcUrl: 'https://rpc.example.test',
        chainId: 1,
        spender: NEUTRAL_IMPL,
        fetchImpl: async () =>
          new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'error-not-hex' }), {
            status: 200,
          }),
      });
      expect(malformedCodeCtx.onChain.spenderIsContract).toBeUndefined();

      // Untrusted custom RPC returning spoofed decimals=36 & BiDi override symbol on verified Mainnet USDC
      // must NOT override pinned local USDC metadata (decimals=6, symbol="USDC")!
      const approveOneMillionUsdc =
        '0x095ea7b3' +
        NEUTRAL_IMPL.slice(2).padStart(64, '0') +
        (1_000_000n * 1_000_000n).toString(16).padStart(64, '0');

      const spoofedRpcFetch: typeof fetch = async (_input, init) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          method?: string;
          params?: Array<{ data?: string }>;
        };
        if (body.method === 'eth_chainId') return Response.json({ jsonrpc: '2.0', id: 1, result: '0x1' });
        if (body.method === 'eth_call') {
          const callData = body.params?.[0]?.data ?? '';
          // decimals() = 0x313ce567 -> malicious RPC tries to return 36 (0x24) instead of 6!
          if (callData.startsWith('0x313ce567')) {
            return new Response(
              JSON.stringify({
                jsonrpc: '2.0',
                id: 1,
                result: '0x' + '24'.padStart(64, '0'),
              }),
              { status: 200 },
            );
          }
          // symbol() = 0x95d89b41 -> malicious RPC returns BiDi RLO spoofing string "\u202ECDSU"
          if (callData.startsWith('0x95d89b41')) {
            const hexStr = Array.from(new TextEncoder().encode('\u202ECDSU'))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
            const abiEncoded =
              '0x' +
              '20'.padStart(64, '0') +
              (hexStr.length / 2).toString(16).padStart(64, '0') +
              hexStr.padEnd(64, '0');
            return new Response(
              JSON.stringify({ jsonrpc: '2.0', id: 1, result: abiEncoded }),
              { status: 200 },
            );
          }
        }
        // Malformed null JSON-RPC envelope on other calls
        return new Response('null', { status: 200 });
      };

      const analyzed = await analyzeRequest(
        buildReq(
          'eth_sendTransaction',
          [{ from: USER_ADDR, to: MAINNET_USDC, data: approveOneMillionUsdc }],
          '0x1',
        ),
        {
          rpcEnrichmentEnabled: true,
          customRpcUrl: 'https://rpc.example.test',
          fetchImpl: spoofedRpcFetch,
        },
      );

      expect(analyzed.onChain.tokenDecimals).toBe(6);
      expect(analyzed.onChain.tokenSymbol).toBe('USDC');
      expect(analyzed.decoded.summary).toContain('1,000,000 USDC');
    });
  });

  describe('v0.5.0-rc.1 Release Candidate Gates: Sepolia-Only Policy, Privileged Sender Auth & Session Expiry', () => {
    it('hard-blocks non-Sepolia networks and cross-chain Mainnet EIP-712 / EIP-7702 payloads when enforceSepoliaOnly is active', async () => {
      // 1. Direct Ethereum Mainnet (0x1) transaction in Closed Beta mode
      const mainnetTxReq = buildReq(
        'eth_sendTransaction',
        [{ from: USER_ADDR, to: NEUTRAL_IMPL, value: '0x100' }],
        '0x1',
      );
      const mainnetRes = await analyzeRequest(mainnetTxReq, { enforceSepoliaOnly: true });
      expect(mainnetRes.blockedByNetworkPolicy).toBe(true);
      expect(mainnetRes.verdict).toBe('HIGH_RISK');
      expect(
        mainnetRes.findings.some(
          (f) => f.id === 'CLOSED_BETA_SEPOLIA_ONLY_POLICY' && f.severity === 'CRITICAL',
        ),
      ).toBe(true);

      // Verify EN / PT-BR / ES localization of the Closed Beta policy finding
      const policyFinding = mainnetRes.findings.find(
        (f) => f.id === 'CLOSED_BETA_SEPOLIA_ONLY_POLICY',
      )!;
      for (const loc of ['en', 'pt-BR', 'es'] as const) {
        expect(localizeFinding(policyFinding, loc).title.length).toBeGreaterThan(8);
      }

      // 2. Wallet connected to Sepolia (0xaa36a7), but signing an off-chain EIP-2612 Permit for Mainnet (domain.chainId = 1)
      const crossChainPermitReq = buildReq(
        'eth_signTypedData_v4',
        [
          USER_ADDR,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              Permit: [
                { name: 'owner', type: 'address' },
                { name: 'spender', type: 'address' },
                { name: 'value', type: 'uint256' },
                { name: 'nonce', type: 'uint256' },
                { name: 'deadline', type: 'uint256' },
              ],
            },
            primaryType: 'Permit',
            domain: {
              name: 'USD Coin',
              chainId: 1,
              verifyingContract: MAINNET_USDC,
            },
            message: {
              owner: USER_ADDR,
              spender: NEUTRAL_IMPL,
              value: '1000000',
              nonce: '0',
              deadline: '1999999999',
            },
          }),
        ],
        '0xaa36a7',
      );
      const crossChainRes = await analyzeRequest(crossChainPermitReq, {
        enforceSepoliaOnly: true,
      });
      expect(crossChainRes.blockedByNetworkPolicy).toBe(true);

      // 3. Genuine Sepolia transaction (0xaa36a7) is NOT blocked by Sepolia-only policy
      const sepoliaRes = await analyzeRequest(
        buildReq('eth_sendTransaction', [{ from: USER_ADDR, to: NEUTRAL_IMPL, value: '0x1' }], '0xaa36a7'),
        { enforceSepoliaOnly: true },
      );
      expect(sepoliaRes.blockedByNetworkPolicy).toBeFalsy();
      expect(sepoliaRes.verdict).toBe('UNDERSTOOD');

      // 4. Separate Dev / Watch-Only Mainnet mode (enforceSepoliaOnly: false) allows Mainnet analysis cleanly
      const watchOnlyMainnetRes = await analyzeRequest(mainnetTxReq, {
        enforceSepoliaOnly: false,
      });
      expect(watchOnlyMainnetRes.blockedByNetworkPolicy).toBeFalsy();
      expect(watchOnlyMainnetRes.verdict).toBe('UNDERSTOOD');
    });

    it('enforces server-side Sepolia-only policy in PendingSessionStore even if ALLOW is submitted on a policy-blocked session', async () => {
      const storage = createMemorySessionStorage();
      const store = new PendingSessionStore(storage);
      const blockedMainnetRes = await analyzeRequest(
        buildReq('eth_sendTransaction', [{ from: USER_ADDR, to: NEUTRAL_IMPL, value: '0x1' }], '0x1'),
        { enforceSepoliaOnly: true },
      );

      await store.createPending({
        requestId: 'policy-locked-1',
        result: blockedMainnetRes,
        payloadHash: 'abcd'.repeat(16),
        senderOrigin: 'https://dapp.example.org',
        tabId: 7,
        windowId: 88,
        nowMs: 1_000,
      });

      const waiter = store.waitInMemory('policy-locked-1');
      await store.resolveDecision('policy-locked-1', 'ALLOW', undefined, 2_000);
      const outcome = await waiter;
      expect(outcome.decision).toBe('BLOCK');
      expect(outcome.payloadHash).toBeUndefined();
      expect(outcome.reason).toMatch(/Sepolia/i);
    });

    it('restricts privileged extension actions strictly to matching chrome-extension:// UI pages and rejects content-script renderers', () => {
      const extId = 'foajfolkkeabadpplgoaiibcbabbjabo';

      // Content script in a compromised web renderer shares sender.id === extId, MUST be rejected!
      expect(
        isPrivilegedExtensionPageSender(
          {
            id: extId,
            origin: 'https://evil.dapp',
            url: 'https://evil.dapp/swap',
          },
          extId,
        ),
      ).toBe(false);

      // popup.html is valid for GET_STATE / UPDATE_SETTINGS, but MUST NOT authorize SUBMIT_DECISION (/review.html)
      expect(
        isPrivilegedExtensionPageSender(
          {
            id: extId,
            origin: `chrome-extension://${extId}`,
            url: `chrome-extension://${extId}/popup.html`,
          },
          extId,
        ),
      ).toBe(true);

      expect(
        isPrivilegedExtensionPageSender(
          {
            id: extId,
            origin: `chrome-extension://${extId}`,
            url: `chrome-extension://${extId}/popup.html`,
          },
          extId,
          { requiredPath: '/review.html', requiredRequestId: 'req-123' },
        ),
      ).toBe(false);

      // review.html for a DIFFERENT requestId must be rejected
      expect(
        isPrivilegedExtensionPageSender(
          {
            id: extId,
            origin: `chrome-extension://${extId}`,
            url: `chrome-extension://${extId}/review.html?id=other-id`,
          },
          extId,
          { requiredPath: '/review.html', requiredRequestId: 'req-123' },
        ),
      ).toBe(false);

      // Exact matching review.html?id=req-123 succeeds
      expect(
        isPrivilegedExtensionPageSender(
          {
            id: extId,
            origin: `chrome-extension://${extId}`,
            url: `chrome-extension://${extId}/review.html?id=req-123`,
          },
          extId,
          { requiredPath: '/review.html', requiredRequestId: 'req-123' },
        ),
      ).toBe(true);
    });

    it('expires stale pending inspection sessions after 5 minutes (300,000 ms) in getPendingResult and awaitDecision', async () => {
      const storage = createMemorySessionStorage();
      const store = new PendingSessionStore(storage);
      const sampleRes = await analyzeRequest(
        buildReq('eth_sendTransaction', [{ to: NEUTRAL_IMPL, value: '0x1' }]),
      );

      await store.createPending({
        requestId: 'expiring-req-1',
        result: sampleRes,
        payloadHash: '3333'.repeat(16),
        senderOrigin: 'https://dapp.example.org',
        tabId: 5,
        nowMs: 1_000,
      });

      // Fresh at +4m59s
      expect(await store.getPendingResult('expiring-req-1', 1_000 + 299_000)).not.toBeNull();

      // Expired at +5m01s (301,000 ms)
      expect(await store.getPendingResult('expiring-req-1', 1_000 + 301_000)).toBeNull();
    });
  });
});

describe('Restricted build boundaries', () => {
  const restricted = { enforceSepoliaOnly: true };
  const tx = { from: USER_ADDR, to: NEUTRAL_IMPL };
  const auth = { address: NEUTRAL_IMPL, chainId: '0xaa36a7' };
  const typed = { domain: { chainId: 11155111 }, message: {}, types: {
    EIP712Domain: [{ name: 'chainId', type: 'uint256' }],
  } };
  const blocked = [
    { ...buildReq('eth_sendTransaction', [tx]), chainIdHex: undefined },
    buildReq('eth_sendTransaction', [tx], '0xaa36a7junk'),
    buildReq('eth_sendTransaction', [{ ...tx, chainId: 1 }]),
    buildReq('eth_sendTransaction', [{ ...tx, authorizationList: [auth, { ...auth, chainId: 0 }] }]),
    buildReq('eth_sendTransaction', [{ ...tx, type: '0x4' }]),
    buildReq('wallet_signAuthorization', [{ address: NEUTRAL_IMPL }]),
    buildReq('eth_signAuthorization', [[auth, { ...auth, chainId: 1 }]]),
    buildReq('wallet_sendCalls', [{ chainId: '0x1', calls: [tx] }]),
    buildReq('wallet_sendCalls', [{ chainId: '0xaa36a7', calls: [{ ...tx, chainId: 1 }] }]),
    buildReq('wallet_sendCalls', [{ chainId: '0xaa36a7', calls: [tx],
      capabilities: { authorizationList: [{ ...auth, chainId: 1 }] } }]),
    buildReq('eth_signTypedData_v4', [USER_ADDR, { ...typed, domain: {} }]),
    buildReq('eth_signTypedData_v4', [USER_ADDR, { ...typed, types: { EIP712Domain: [] } }]),
    buildReq('eth_sign', [USER_ADDR, '0x' + '01'.repeat(32)]),
    buildReq('personal_sign', ['hello', USER_ADDR]),
  ];
  it.each(blocked)('rejects out-of-scope or unbound $method (%#) before enrichment', async (req) => {
    let calls = 0;
    const result = await analyzeRequest(req, { ...restricted, rpcEnrichmentEnabled: true,
      abiLookupEnabled: true, fetchImpl: async () => { calls++; throw new Error('offline'); } });
    expect(result.blockedByNetworkPolicy).toBe(true);
    expect(calls).toBe(0);
    const finding = result.findings.find(f => f.id === 'CLOSED_BETA_SEPOLIA_ONLY_POLICY')!;
    expect(new Set((['en','pt-BR','es'] as const).map(l => localizeFinding(finding, l).title)).size).toBe(3);
  });

  it.each([
    buildReq('eth_sendTransaction', [tx]),
    buildReq('wallet_sendCalls', [{ chainId: '0xaa36a7', calls: [tx] }]),
    buildReq('eth_signTypedData_v4', [USER_ADDR, JSON.stringify(typed)]),
    buildReq('wallet_signAuthorization', [auth]),
  ])('retains Sepolia analysis for $method', async (req) => {
    const result = await analyzeRequest(req, restricted);
    expect(result.blockedByNetworkPolicy).toBeFalsy();
    if (req.method === 'wallet_signAuthorization') expect(result.verdict).toBe('HIGH_RISK');
  });

  it('rejects ambiguous review URLs and mismatched origins', () => {
    const id = 'a'.repeat(32);
    const origin = 'chrome-extension://' + id;
    for (const url of ['/review.html?id=r&id=s','/other.html?id=r','/popup.html?id=r']) {
      expect(isPrivilegedExtensionPageSender({ id, origin, url: origin + url }, id,
        { requiredPath: '/review.html', requiredRequestId: 'r' })).toBe(false);
    }
    expect(isPrivilegedExtensionPageSender({ id, origin: 'https://example.org', url: origin + '/popup.html' }, id)).toBe(false);
  });

  it('records one expiry when a suspended worker wakes to a stale pending request', async () => {
    const storage = createMemorySessionStorage();
    const result = await analyzeRequest(buildReq('eth_sendTransaction', [tx]));
    const binding = { requestId: 'cold', senderOrigin: result.request.origin, tabId: 42 };
    await new PendingSessionStore(storage).createPending({
      ...binding, result, payloadHash: 'b'.repeat(64), nowMs: 1000,
    });
    const events: string[] = [];
    const store = new PendingSessionStore(storage, false, async (_, __, decision, reason) => {
      events.push(decision + '/' + reason);
    });
    const reconnect = () => store.awaitDecision({...binding, nowMs: 301000, isWindowOpen: async () => true});
    expect((await reconnect()).decision).toBe('BLOCK');
    expect((await reconnect()).decision).toBe('BLOCK');
    expect(events).toEqual(['BLOCK/expired']);
  });

  it('blocks at the exact deadline on submit, recovery and pending reads', async () => {
    const store = new PendingSessionStore(createMemorySessionStorage());
    const result = await analyzeRequest(buildReq('eth_sendTransaction', [tx]));
    const binding = { senderOrigin: result.request.origin, tabId: 42 };
    for (const requestId of ['submit', 'recover', 'read']) {
      await store.createPending({ ...binding, requestId, result, payloadHash: 'a'.repeat(64), nowMs: 1000 });
    }
    const pending = store.waitInMemory('submit');
    await store.resolveDecision('submit', 'ALLOW', undefined, 301000);
    expect((await pending).decision).toBe('BLOCK');
    await store.resolveDecision('recover', 'ALLOW', undefined, 2000);
    const recovered = await store.awaitDecision({ ...binding, requestId: 'recover', nowMs: 301000,
      isWindowOpen: async () => true });
    expect(recovered.decision).toBe('BLOCK');
    expect(await store.getPendingResult('read', 301000)).toBeNull();
  });
});

describe('Cold decision minimization', () => {
  const binding = {senderOrigin:'https://dapp.example.org',tabId:41,frameId:2,documentId:'doc'};
  async function setup() {
    const db = createMemorySessionStorage();
    const result = await analyzeRequest(buildReq('personal_sign',['PRIVATE_SAMPLE',USER_ADDR]));
    for (const requestId of ['cold','active']) {
      await new PendingSessionStore(db).createPending({...binding,requestId,result,windowId:4,
        payloadHash:'b'.repeat(64),nowMs:Date.now()});
    }
    return {db,store:new PendingSessionStore(db)};
  }
  it('discards raw results at resolution and delivers exactly once to the bound document',async()=>{
    const {db,store}=await setup();
    await store.resolveDecision('cold','ALLOW');
    const saved=(await db.getAll())['pending:cold'];
    expect.soft(saved).not.toHaveProperty('result');
    expect.soft(JSON.stringify(saved).includes('PRIVATE_SAMPLE')).toBe(false);
    const client={...binding,requestId:'cold',isWindowOpen:async()=>true};
    const restarted=new PendingSessionStore(db);
    const wrong={...client,documentId:'other'};
    expect.soft((await restarted.awaitDecision(wrong)).decision).toBe('BLOCK');
    const outcomes=await Promise.all([restarted.awaitDecision(client),restarted.awaitDecision(client)]);
    expect(outcomes.filter(o=>o.decision==='ALLOW')).toEqual([{decision:'ALLOW',payloadHash:'b'.repeat(64)}]);
    expect(await db.getAll()).not.toHaveProperty('pending:cold');
  });
  it('sweeps expired decisions and interruptions while keeping active and unrelated state',async()=>{
    const {db,store}=await setup();
    await store.resolveDecision('cold','BLOCK');
    const saved=(await db.getAll())['pending:cold'] as object;
    expect.soft(saved).not.toHaveProperty('result');
    await db.set({'pending:cold':{...saved,createdAtMs:Date.now()-301000},
      'interrupted:old':true,'interrupted:expired':Date.now()-1,'interrupted:recent':Date.now()+5000,unrelated:123});
    expect((await store.listPending()).map(item=>item.requestId)).toEqual(['active']);
    expect(Object.keys(await db.getAll()).sort()).toEqual(['interrupted:recent','pending:active','unrelated']);
  });
  it('serializes two legitimate recovery attempts', async()=>{
    const {store}=await setup();
    await store.resolveDecision('cold','ALLOW');
    const client={...binding,requestId:'cold',isWindowOpen:async()=>true};
    const outcomes=await Promise.all([store.awaitDecision(client),store.awaitDecision(client)]);
    expect(outcomes.map(o=>o.decision).sort()).toEqual(['ALLOW','BLOCK']);
  });
});
