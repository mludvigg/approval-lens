import { describe, expect, it } from 'vitest';
import { analyzeRequest } from '../src/core/analyzer';
import { buildSanitizedReport, renderHtmlReport } from '../src/core/report';
import { canonicalJson, deepFreeze, hashRpcPayload, safeClone, snapshotRpc } from '../src/shared/protocol';

describe('TOCTOU Payload Freezing & Canonical Hashing', () => {
  it('reads method and parameters once and binds legacy correlation to the hash input', async()=>{
    let methods=0, reads=0;
    const tx={value:'0x1'};
    const source={get method(){methods++;return 'eth_sendTransaction';},
      get params(){reads++;return [tx];},id:7,jsonrpc:'2.0'};
    const frozen=snapshotRpc(source);
    source.id=8;
    tx.value='0x2';
    expect([methods,reads]).toEqual([1,1]);
    expect(frozen).toEqual({method:'eth_sendTransaction',params:[{value:'0x1'}],id:7,jsonrpc:'2.0'});
    expect(Object.isFrozen(frozen.params[0])).toBe(true);
    expect(await hashRpcPayload(frozen.method,frozen.params)).toBe(
      await hashRpcPayload('eth_sendTransaction',[{value:'0x1'}]));
    expect(()=>snapshotRpc({method:'personal_sign',params:[new Map()]})).toThrow();
  });

  it('produces identical SHA-256 regardless of object key order', async () => {
    const h1 = await hashRpcPayload('eth_sendTransaction', [{ to: '0xabc', value: '0x1' }]);
    const h2 = await hashRpcPayload('eth_sendTransaction', [{ value: '0x1', to: '0xabc' }]);
    expect(h1).toBe(h2);
    expect(canonicalJson({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
  });

  it('prevents caller-side object mutation from altering frozen snapshot', () => {
    const mutableTx = { to: '0x1111', data: '0x095ea7b3' };
    const frozen = deepFreeze(safeClone([mutableTx]));

    // Simulate malicious dApp mutating its original object after calling provider.request
    mutableTx.to = '0xbad0';
    mutableTx.data = '0xffffffff';

    expect(frozen[0].to).toBe('0x1111');
    expect(() => {
      (frozen[0] as { to: string }).to = '0xhacked';
    }).toThrow();
  });
});

describe('Sanitized Report Generation & XSS Escaping', () => {
  it('redacts owner address, strips URL query tokens, and escapes HTML injection payloads', async () => {
    const result = await analyzeRequest({
      requestId: 'xss-test-1',
      createdAt: '2026-11-21T00:00:00.000Z',
      method: 'eth_signTypedData_v4',
      params: [
        '0x1111111111111111111111111111111111111111',
        JSON.stringify({
          primaryType: 'Permit',
          domain: {
            name: '<script>alert(1)</script>',
            verifyingContract: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
          },
          message: {
            owner: '0x1111111111111111111111111111111111111111',
            spender: '0xbad0000000000000000000000000000000000bad',
            value: '1000',
            deadline: '1900000000',
          },
        }),
      ],
      payloadHash: 'abcd'.repeat(16),
      origin: 'https://dapp.example/claim?session_token=SECRET123#frag',
    });

    const report = buildSanitizedReport(result, 'BLOCK');
    expect(report.origin).toBe('https://dapp.example');
    expect(report.decoded.owner).toContain('(redacted)');
    expect(report.decoded.owner).not.toBe('0x1111111111111111111111111111111111111111');

    const html = renderHtmlReport(report);
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('SECRET123');
    expect(html).toContain('Approval Lens — Sanitized Inspection Report');
  });

  it('redacts active account across decodedArgs, rawPreview, self-transfers, and embedded URL tokens while preserving counterparty addresses', async () => {
    const activeWallet = '0x1111111111111111111111111111111111111111';
    const siweText =
      'app.example.org wants you to sign in with your Ethereum account:\n' +
      activeWallet +
      '\n\nURI: https://app.example.org/auth/callback?secret_nonce=998877#session';
    const hexMsg =
      '0x' +
      Array.from(new TextEncoder().encode(siweText), (b) => b.toString(16).padStart(2, '0')).join(
        '',
      );

    const siweRes = await analyzeRequest({
      requestId: 'redact-siwe-1',
      createdAt: '2026-12-15T00:00:00.000Z',
      method: 'personal_sign',
      params: [hexMsg, activeWallet],
      payloadHash: '1111'.repeat(16),
      origin: 'https://app.example.org/login?jwt=SUPER_SECRET',
      account: activeWallet,
    });

    const siweReport = buildSanitizedReport(siweRes, 'BLOCK');
    const serialized = JSON.stringify(siweReport);
    expect(serialized).not.toContain(activeWallet);
    expect(serialized).not.toContain('998877');
    expect(serialized).not.toContain('SUPER_SECRET');
    expect(siweReport.decoded.rawPreview).toBeUndefined();

    // Third-party spender & token contract MUST remain intact for security triage
    const spender = '0xbad0000000000000000000000000000000000bad';
    const selfTx = await analyzeRequest({
      requestId: 'redact-tx-2',
      createdAt: '2026-12-15T00:00:00.000Z',
      method: 'eth_sendTransaction',
      params: [{ from: activeWallet, to: spender, value: '0x100' }],
      payloadHash: '2222'.repeat(16),
      origin: 'https://app.example.org',
      account: activeWallet,
    });
    const txReport = buildSanitizedReport(selfTx, 'BLOCK');
    expect(txReport.decoded.recipient?.toLowerCase()).toBe(spender);
    expect(JSON.stringify(txReport)).not.toContain(activeWallet);
  });
});

describe('Truthful External Query Accounting (Session ABI Cache vs. Network Calls)', () => {
  it('does not count Sourcify session-cache hits or locally rejected custom RPC URLs as executed network queries', async () => {
    const { countExecutedExternalQueries } = await import('../src/core/abiLookup');
    const { encodeFunctionData, parseAbi } = await import('viem');

    const customAbi = parseAbi(['function depositStake(uint256 poolId)']);
    const calldata = encodeFunctionData({
      abi: customAbi,
      functionName: 'depositStake',
      args: [7n],
    });

    const abiCache = new Map();
    let networkCalls = 0;
    const mockFetch: typeof fetch = async () => {
      networkCalls += 1;
      return new Response(
        JSON.stringify({
          abi: customAbi,
          match: 'exact_match',
          compilation: { name: 'StakingPool' },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const req = {
      requestId: 'cache-count-1',
      createdAt: '2026-12-15T00:00:00.000Z',
      method: 'eth_sendTransaction' as const,
      params: [{ to: '0x2222222222222222222222222222222222222222', data: calldata }],
      payloadHash: '3333'.repeat(16),
      origin: 'https://staking.example.org',
      chainIdHex: '0xaa36a7',
    };

    // 1. Cold cache: 1 real Sourcify query executed
    const first = await analyzeRequest(req, {
      abiLookupEnabled: true,
      abiCache,
      fetchImpl: mockFetch,
    });
    expect(networkCalls).toBe(1);
    expect(countExecutedExternalQueries(first.networkLog)).toBe(1);

    // 2. Warm cache: 0 new network calls -> countExecutedExternalQueries MUST be 0
    const second = await analyzeRequest(req, {
      abiLookupEnabled: true,
      abiCache,
      fetchImpl: mockFetch,
    });
    expect(networkCalls).toBe(1);
    expect(second.networkLog.some((e) => e.status === 'cached')).toBe(true);
    expect(countExecutedExternalQueries(second.networkLog)).toBe(0);

    // 3. Locally rejected unsafe custom RPC URL (http://) with no fallback chain -> 0 network calls
    const rejectedRpc = await analyzeRequest(
      { ...req, chainIdHex: '0x999999' },
      {
        rpcEnrichmentEnabled: true,
        customRpcUrl: 'http://127.0.0.1:8545',
        fetchImpl: mockFetch,
      },
    );
    expect(networkCalls).toBe(1);
    expect(countExecutedExternalQueries(rejectedRpc.networkLog)).toBe(0);
  });
});
