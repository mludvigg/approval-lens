import { describe, expect, it, vi } from 'vitest';
import { encodeAbiParameters, encodeFunctionData, maxUint256, parseAbi, parseAbiParameters, zeroAddress } from 'viem';
import { CALIBRATION_CORPUS } from '../src/benchmark/calibration';
import { analyzeRequest } from '../src/core/analyzer';
import { countExecutedExternalQueries } from '../src/core/abiLookup';
import { buildCompactReviewLead, buildPlainEnglishSummary, collectBridgeActions, formatCurrentOnChainAllowance,
  formatDeadline, formatTokenAmount, resolveFocalMeasure } from '../src/core/format';
import { getFindingBadgeLabel, localizeFinding, localizeNetworkLogEntry } from '../src/core/i18n';
import { buildSanitizedReport, renderHtmlReport } from '../src/core/report';

const req = (id: string) => structuredClone(CALIBRATION_CORPUS.find(x => x.id === id)!.request);
const nowMs = Date.parse('2026-12-17T12:00:00Z');
const aave = req('CAL-AAVE-PERMIT');
const owner = aave.account!;
const usdc = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const pool = '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2';
const permit2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const router = '0x2d01411773c8c24805306e89a41f7855c3c4fe65';
const arbUsdc = '0xaf88d065e77c8cc2239327c5edb3a432268e5831';

describe('Founder acceptance · sanitized static requests', () => {
  it('separates submission from persistent exposure in review, history and export', async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const result = await analyzeRequest(aave, { nowMs, fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(countExecutedExternalQueries(result.networkLog)).toBe(0);
    expect(result.verdict).toBe('REVIEW_NEEDED');
    expect(resolveFocalMeasure(result).value).toContain('1 USDC');
    expect(result.assessment?.exposure).toMatchObject({classification:'CAPPED_PERSISTENT',isTimeBounded:false,sigDeadline:'1797609600'});
    expect(result.assessment?.exposure.deadline).toBeUndefined();
    for (const locale of ['en','pt-BR','es'] as const) {
      const summary = buildPlainEnglishSummary(result,locale);
      expect(summary).toMatch(/Aave v3 Pool.*1 USDC.*UTC/);
      expect(summary).toMatch(/does not automatically expire|não expira automaticamente|no vence automáticamente/);
    }
    const html = renderHtmlReport(buildSanitizedReport(result));
    expect(html).toContain('Signature Submission Deadline');
    expect(html).not.toContain('Allowance / Order Expiration');
    expect(html).not.toContain(owner);
  });

  for (const existing of [0n, 2300000n, maxUint256, null]) {
    it('binds current allowance to owner/token/spender/network and identifies the USDC proxy: ' + existing, async () => {
      const queries: string[] = [];
      const fetchImpl: typeof fetch = async (_,init) => {
        const {method,params} = JSON.parse(String(init?.body));
        queries.push(method);
        let result = '0x';
        if (method === 'eth_chainId') result = '0x1';
        if (method === 'eth_getCode') result = '0x6060';
        if (method === 'eth_getStorageAt') result = '0x' + '0'.repeat(24) + '9'.repeat(40);
        if (method === 'eth_call' && params[0].data.startsWith('0xdd62ed3e')) {
          expect(params[0].to.toLowerCase()).toBe(usdc);
          expect(params[0].data.toLowerCase()).toBe('0xdd62ed3e' + owner.slice(2).padStart(64,'0') + pool.slice(2).padStart(64,'0'));
          result = existing === null ? '0x12' : '0x' + existing.toString(16).padStart(64,'0');
        }
        return Response.json({id:1,jsonrpc:'2.0',result});
      };
      const res = await analyzeRequest(aave,{nowMs,fetchImpl,rpcEnrichmentEnabled:true,abiLookupEnabled:true});
      expect(res.verdict).toBe('REVIEW_NEEDED');
      expect(res.onChain.currentAllowanceRaw).toBe(existing?.toString());
      expect(res.decoded.amountRaw).toBe('1000000');
      expect(formatCurrentOnChainAllowance(res)).toContain(existing === null ? 'Unavailable' :
        existing === 0n ? '0 USDC' : existing === maxUint256 ? 'Unlimited USDC' : '2.3 USDC');
      expect(res.onChain.proxyTargetAddress?.toLowerCase()).toBe(usdc);
      const proxy = res.findings.find(f => f.id === 'EIP1967_PROXY_CONTRACT')!;
      expect(proxy.title).toContain('USDC token contract');
      expect(localizeFinding(proxy, 'pt-BR').title).toContain('USDC');
      expect(res.networkLog.some(e => /sourcify|4byte/i.test(e.target))).toBe(false);
      expect(countExecutedExternalQueries(res.networkLog)).toBe(queries.length);
      expect(queries).toContain('eth_chainId');
      expect(JSON.stringify(buildSanitizedReport(res))).not.toContain(owner);
      for (const e of res.networkLog) expect(localizeNetworkLogEntry(e,'pt-BR').purpose).not.toMatch(/^(Read|Check|Verify)/);
    });
  }

  it('withholds mismatched RPC state, preserving independent warnings', async () => {
    const result = await analyzeRequest(aave,{nowMs,rpcEnrichmentEnabled:true,fetchImpl:async (_,init) => {
      const {method} = JSON.parse(String(init?.body));
      return Response.json({result:method === 'eth_chainId' ? '0xa4b1' : '0x'});
    }});
    expect(result.onChain.currentAllowanceRaw).toBeUndefined();
    expect(result.networkLog.some(e=>e.status==='skipped')).toBe(true);
    expect(result.findings.some(f=>f.id==='EOA_SPENDER_DETECTED')).toBe(true);
    expect(result.verdict).toBe('HIGH_RISK');
  });

  it('keeps CoW unlimited high without a malicious match', async () => {
    const result = await analyzeRequest(req('CAL-COW-PERMIT'),{nowMs});
    expect(result.verdict).toBe('HIGH_RISK');
    expect(buildCompactReviewLead(result)).toMatch(/GPv2VaultRelayer.*future balances.*2031/);
    expect(result.findings.some(f=>f.id.startsWith('KNOWN_MALICIOUS'))).toBe(false);
    expect(result.assessment?.exposure.isTimeBounded).toBe(false);
  });

  it('checks canonical Lido address, exact shape, referral and chain with no lookups', async () => {
    const input = req('CAL-LIDO');
    const fetchImpl = vi.fn<typeof fetch>();
    const result = await analyzeRequest(input,{nowMs,fetchImpl});
    expect(result.decoded.abiSource).toBe('local');
    expect(result.decoded.decodedArgs?.[0].name).toBe('_referral');
    expect(resolveFocalMeasure(result,'pt-BR').primaryValue).toBe('0,00013 ETH');
    expect(fetchImpl).not.toHaveBeenCalled();
    const tx = input.params[0] as {data:string;to:string};
    for (const other of [{...input,chainIdHex:'0xa4b1'}, {...input,params:[{...tx,to:pool}]},
      {...input,params:[{...tx,data:tx.data+'00'}]}]) {
      const unknown = await analyzeRequest(other,{nowMs});
      expect(unknown.decoded.kind).toBe('UNKNOWN_CALLDATA');
      expect(unknown.verdict).toBe('HIGH_RISK');
    }
    expect(getFindingBadgeLabel({id:'SOURCIFY_VERIFIED_DECODE',source:'sourcify_abi',severity:'INFO',title:'',explanation:''},'es')).toContain('externa');
  });

  it('shows only the actual grants and explicitly limits V4 claims',async()=>{
    const result = await analyzeRequest(req('CAL-V4-TWO'),{nowMs});
    for (const locale of ['en','pt-BR','es'] as const) {
      const lead = buildCompactReviewLead(result,locale);
      expect(lead).toMatch(/Permit2.*Universal Router.*UTC.*V4/);
      expect(lead).not.toContain('ERC-20');
      expect(lead).toMatch(/Final output unverified|Saída final não verificada|Salida final sin verificar/);
      expect(lead).not.toMatch(/network|rede de destino|red de destino/i);
    }
    expect(result.verdict).toBe('HIGH_RISK');
  });

  it('decodes a bounded Arbitrum v2.1.2 Across tuple only at its deployment',async()=>{
    const encoded = encodeAbiParameters(parseAbiParameters('(address,address,address,address,uint256,uint256,uint256,address,uint32,uint32,uint32,bytes,bool)'),
      [[pool, pool, arbUsdc, usdc, 2000000n, 1900000n, 1n, zeroAddress, 1797000000, 1899936000, 0, '0x', false]]);
    const data = encodeFunctionData({abi:parseAbi(['function execute(bytes,bytes[])']),functionName:'execute',args:['0x40',[encoded]]});
    const analyze = (to:string,chainIdHex:string) => analyzeRequest({...aave,method:'eth_sendTransaction',chainIdHex,params:[{from:owner,to,data}]},{nowMs});
    const result = await analyze(router,'0xa4b1');
    const [step] = collectBridgeActions(result.decoded);
    expect(step.bridgeDetails).toMatchObject({destinationChainId:1,sourceChainId:42161,destinationAmountRaw:'1900000',destinationKnown:true});
    expect(step.amountRaw).toBe('2000000');
    expect(step.recipient?.toLowerCase()).toBe(pool);
    expect(result.findings.some(f=>f.id==='THIRD_PARTY_RECIPIENT')).toBe(true);
    expect(result.findings.some(f=>f.id==='KNOWN_CONTRACT_CHAIN_MISMATCH')).toBe(false);
    for (const wrong of [await analyze(router,'0x1'),await analyze(pool,'0xa4b1')]) {
      expect(collectBridgeActions(wrong.decoded)).toHaveLength(0);
      expect(wrong.decoded.unsupportedCommands).toContain('0x40');
    }
  });

  it('distinguishes one-time transfers, signature submission and allowance expiry',async()=>{
    const sign = (primaryType:string,message:object) => analyzeRequest({...aave,params:[owner,{
      primaryType,domain:{chainId:1,verifyingContract:permit2},message:{spender:pool,...message}}]},{nowMs});
    const grant = await sign('PermitSingle',{details:{token:usdc,amount:'1',expiration:'1899936000'},sigDeadline:'1797609600'});
    expect(grant.assessment?.exposure).toMatchObject({classification:'CAPPED_TEMPORARY',deadline:'1899936000',sigDeadline:'1797609600'});
    expect(buildPlainEnglishSummary(grant)).toMatch(/0.000001 USDC.*2030.*2026/);
    const once = await sign('PermitTransferFrom',{permitted:{token:usdc,amount:'1'},nonce:'7',deadline:'1899936000'});
    expect(once.assessment?.exposure).toMatchObject({classification:'ONE_TIME_PERMIT',isTimeBounded:false,sigDeadline:'1899936000'});
    expect(once.assessment?.exposure.deadline).toBeUndefined();
    expect(buildPlainEnglishSummary(once)).toContain('one-time');
  });

  it('does not reinterpret seconds as milliseconds or round exact fractional units',()=>{
    expect(formatDeadline('4102444801','en',nowMs)).toContain('2100');
    expect(formatDeadline('1000000000001','en',nowMs)).not.toContain('2001');
    expect(formatDeadline('9999999999999999','en',nowMs)).toContain('out-of-range');
    expect(formatDeadline(undefined)).toBe('—');
    expect(formatTokenAmount('1000000000000000001',18,'ETH')).toBe('1.000000000000000001 ETH');
  });
});

describe('Founder acceptance · additional regression checks', () => {
  it('keeps both grants in a three-step V4 batch and never infers a destination from the site', async () => {
    const input = req('CAL-DEFI-01');
    const v4 = req('CAL-V4-TWO');
    type Batch = { calls: Array<{to:string; data:string}> };
    (input.params[0] as Batch).calls[2] = (v4.params[0] as Batch).calls[1];
    input.origin = 'https://app.uniswap.org';
    const result = await analyzeRequest(input,{nowMs,mainnetPolicy:true});
    expect(result.verdict).toBe('HIGH_RISK');
    expect(result.assessment?.confidence.classification).toBe('PARTIAL_DECODE');
    expect(result.assessment?.exposure.classification).toBe('BROAD_PERSISTENT');
    expect(result.decoded.subActions).toHaveLength(3);
    expect(result.findings.filter(f => f.id === 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL')).toHaveLength(2);
    expect(buildCompactReviewLead(result)).toMatch(/ERC-20.*until revoked.*Permit2 allowance.*UTC.*V4.*unverified/);
    expect(collectBridgeActions(result.decoded)).toHaveLength(0);
  });

  it('keeps optional RPC failure separate from a zero current allowance',async()=>{
    const result = await analyzeRequest(aave,{nowMs,rpcEnrichmentEnabled:true,abiLookupEnabled:true,
      fetchImpl: async () => new Response('',{status:503})});
    expect(result.verdict).toBe('REVIEW_NEEDED');
    expect(result.onChain.currentAllowanceRaw).toBeUndefined();
    expect(result.networkLog.some(x => x.status === 'error')).toBe(true);
    expect(result.networkLog.some(x => x.status === 'skipped')).toBe(true);
    expect(result.networkLog.some(x => x.status === 'ok')).toBe(false);
    expect(formatCurrentOnChainAllowance(result,'pt-BR')).toMatch(/^Indisponível/);
  });

  it('uses the Lido local ABI even when both optional paths are enabled',async()=>{
    const result = await analyzeRequest(req('CAL-LIDO'),{nowMs,rpcEnrichmentEnabled:true,abiLookupEnabled:true,
      fetchImpl: async (_,init) => {
        const {method,params} = JSON.parse(String(init?.body));
        const getter = method === 'eth_call' && params[0].data === '0x5c60da1b';
        return Response.json({id:1,jsonrpc:'2.0',result:getter ? '0x'+'0'.repeat(24)+'7'.repeat(40)
          : method === 'eth_getCode' ? '0x6060' : '0x'+'0'.repeat(64)});
      }});
    expect(result.verdict).toBe('REVIEW_NEEDED');
    expect(result.onChain.proxyKind).toBe('CUSTOM_IMPL_PROXY');
    expect(result.decoded.abiSource).toBe('local');
    expect(result.networkLog.some(x=>/sourcify|4byte/i.test(x.target))).toBe(false);
    expect(result.findings.some(x=>x.source==='rpc_read')).toBe(true);
    expect(resolveFocalMeasure(result).primaryValue).toBe('0.00013 ETH');
    expect(result.assessment?.simulationPerformed).toBe(false);
  });
});
