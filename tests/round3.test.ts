import { describe, expect, it, vi } from 'vitest';
import { zeroAddress, type Hex } from 'viem';
import { analyzeRequest } from '../src/core/analyzer';
import { buildCompactReviewLead } from '../src/core/format';
import { operationFacts, viewModel } from '../src/core/inspectionFacts';
import { buildSanitizedReport, renderHtmlReport } from '../src/core/report';
import type { InspectionRequest } from '../src/core/types';
import { hashRpcPayload } from '../src/shared/protocol';
import { nowMs, owner, other, request, usdc, arbUSDC } from './postHtmlFixtures';
import { roundSwap } from './round2Fixtures';
import { depositData, relayBatch, relay } from './round3Fixtures';

const locales = ['pt-BR','en','es'] as const;
async function inspect(req:InspectionRequest) {
  req.payloadHash=await hashRpcPayload(req.method,req.params);
  const original=structuredClone(req);
  const fetchImpl=vi.fn<typeof fetch>();
  const result=await analyzeRequest(req,{nowMs,fetchImpl,rpcEnrichmentEnabled:false,abiLookupEnabled:false});
  expect(req).toEqual(original);
  expect(fetchImpl).not.toHaveBeenCalled();
  const report=buildSanitizedReport(result,'BLOCK','explicit');
  const html=locales.map(locale=>renderHtmlReport(report,locale));
  for (const file of [JSON.stringify(report),...html]) {
    expect(file.toLowerCase().includes(owner.slice(2))).toBe(false);
    for (const field of [req.payloadHash,'BLOCK',result.verdict]) expect(file).toContain(field);
  }
  return {result,report,html};
}

describe('Round 3 local requests',()=>{
  for (const mode of ['05b','05c'] as const) it(mode+' keeps a 22-byte suffix unverified',async()=>{
    const {result,html}=await inspect(roundSwap(mode,22));
    const route=result.decoded.subActions!.at(-1)!;
    expect(result.verdict).toBe('HIGH_RISK');
    expect(route).toMatchObject({outerEncoding:'non_canonical',trailingBytes:22});
    expect(route.minOutputRaw).toBeUndefined();
    expect(route.recipient).toBeUndefined();
    const details=operationFacts(viewModel(result,'pt-BR'),'pt-BR').join(' ');
    const lead=buildCompactReviewLead(result,'pt-BR');
    for(const s of [lead,details,html[0]]){
      expect(s).toContain('Destinatário final não verificado');
      expect(s).toContain(mode==='05b'?'TAKE':'UNWRAP_WETH');
      expect(s).toContain(mode==='05b'?'0,000841093301474795 ETH':'0,000959678796171305 ETH');
      expect(s).toContain('USDC sem limite');
      expect(s.replace(/0x[a-f0-9]{4}\.\.\.[a-f0-9]{4}/gi,'')).not.toMatch(/Destinatário · Desconhecido|Ilimitado USDC|\.\s*·|\.\./);
    }
    expect(details).not.toContain(owner);
  });
  for (const chain of ['0xa4b1','0x1']) it('matches only a canonical amount-bearing deposit '+chain,async()=>{
    const token=chain==='0x1'?usdc:arbUSDC;
    const {result,html,report}=await inspect(relayBatch(depositData(token),relay,chain));
    expect(result.verdict).toBe('HIGH_RISK');
    expect(result.assessment?.exposure).toMatchObject({classification:'BROAD_PERSISTENT',amountRaw:String(2n**256n-1n)});
    const deposit=result.decoded.subActions![1];
    expect(deposit).toMatchObject({selector:'0xe8017952',protocolName:'Relay',amountRaw:'1250000',depositor:owner,
      abiSource:'local',isPartialDecode:true});
    expect(deposit.tokenAddress?.toLowerCase()).toBe(token);
    expect(deposit.recipient).toBeUndefined();
    expect(deposit.outputTokenAddress).toBeUndefined();
    expect(deposit.bridgeDetails?.destinationChainId).toBeUndefined();
    expect(JSON.stringify(report)).not.toContain('9a'.repeat(32));
    for (const [i,locale] of locales.entries()) for (const text of [html[i],buildCompactReviewLead(result,locale)]) {
      expect(text).toContain(locale==='en'?'1.25 USDC':'1,25 USDC');
      expect(text).toContain(['Depositante','Depositor','Depositante'][i]);
      expect(text).toContain(['Entrega não verificada','Delivery unverified','Entrega sin verificar'][i]);
    }
  });
  for (const [name,data,target,chain] of [
    ['truncated',depositData().slice(0,-2),relay,'0xa4b1'],
    ['extra bytes',depositData()+'00',relay,'0xa4b1'],
    ['dirty address','0xe8017952ff'+depositData().slice(12),relay,'0xa4b1'],
    ['wrong address',depositData(),other,'0xa4b1'],
    ['wrong network',depositData(),relay,'0x2105'],
    ['unknown selector','0x11223344',relay,'0xa4b1'],
    ['zero token',depositData(zeroAddress),relay,'0xa4b1'],
  ] as const) it('does not attribute '+name,async()=>{
    const {result,report,html}=await inspect(relayBatch(data,target,chain));
    expect(result.verdict).toBe('HIGH_RISK');
    expect(result.decoded.subActions![1].kind).toBe('UNKNOWN_CALLDATA');
    expect(result.findings.find(f=>f.id==='OPAQUE_CALLDATA')?.explanation).toContain('This call is part');
    expect(JSON.stringify(report)).not.toContain('rawPreview');
    for (const [i,locale] of locales.entries()) for(const text of [html[i],buildCompactReviewLead(result,locale)]) {
      expect(text.includes(['mesmo endereço','same address','misma dirección'][i])).toBe(target===relay);
      expect(text).not.toContain('1,25 USDC');
    }
  });
  it('rejects conflicting chains, a missing network and ETH attached to a nonpayable method',async()=>{
    const req=relayBatch();
    const tx=request(relay,depositData(),1n,'0xa4b1');
    const missing={...request(relay,depositData()),chainIdHex:undefined};
    for (const input of [tx,missing,{...req,chainIdHex:'0x1'}]) {
      const {result}=await inspect(input);
      expect((result.decoded.subActions?.[1]??result.decoded).kind).toBe('UNKNOWN_CALLDATA');
    }
  });
  it('keeps a different depositor private without attributing a recipient',async()=>{
    const {result,report,html}=await inspect(relayBatch(depositData(arbUSDC,other)));
    expect(result.decoded.subActions![1].depositor).toBe(other);
    expect(result.decoded.subActions![1].recipient).toBeUndefined();
    for(const text of [JSON.stringify(report),...html])expect(text.includes(other)).toBe(false);
  });
  it('distinguishes the zero depositor alias from the final recipient',async()=>{
    const {html}=await inspect(relayBatch(depositData(arbUSDC,zeroAddress)));
    for(const file of html)expect(file).toContain('msg.sender');
  });
  it('does not identify the allowance-based overload as an explicit amount',async()=>{
    const data='0x5a1ee3ac'+depositData().slice(10,138)+depositData().slice(-64);
    const {result}=await inspect(relayBatch(data));
    expect(result.decoded.subActions![1].kind).toBe('UNKNOWN_CALLDATA');
    expect(result.verdict).toBe('HIGH_RISK');
  });
  it('keeps the native case separate and opaque',async()=>{
    const data=('0x49290c1c'+'0'.repeat(24)+owner.slice(2)+'99'.repeat(32)) as Hex;
    const {result}=await inspect(request(relay,data,682499586204124n));
    expect(result.decoded.kind).toBe('UNKNOWN_CALLDATA');
    expect(result.verdict).toBe('HIGH_RISK');
  });
});
