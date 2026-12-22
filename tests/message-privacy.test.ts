import { describe, expect, it, vi } from 'vitest';
import { analyzeRequest } from '../src/core/analyzer';
import { buildSanitizedReport, renderHtmlReport } from '../src/core/report';
import type { InspectionRequest, InspectionResult } from '../src/core/types';
import { hashRpcPayload } from '../src/shared/protocol';
import { formats, opaqueRequest, signers, signRequest } from './messageFixtures';
import { nowMs, other } from './postHtmlFixtures';

async function local(req: InspectionRequest) {
  req.payloadHash = await hashRpcPayload(req.method, req.params);
  const before = structuredClone(req);
  const fetchImpl = vi.fn<typeof fetch>();
  const result = await analyzeRequest(req, { nowMs, rpcEnrichmentEnabled: false, abiLookupEnabled: false, fetchImpl });
  expect(fetchImpl).not.toHaveBeenCalled();
  expect(req).toEqual(before);
  return result;
}

function check(result: InspectionResult, accounts: string[], keep: string[] = []) {
  const before = structuredClone(result);
  const report = buildSanitizedReport(result, 'BLOCK');
  const files = [JSON.stringify(report), ...(['pt-BR', 'en', 'es'] as const).map(l => renderHtmlReport(report, l))];
  for (const file of files) {
    for (const account of accounts)
      expect.soft(file.toLowerCase().includes(account.slice(2).toLowerCase())).toBe(false);
    for (const value of [result.request.payloadHash, result.verdict, 'BLOCK', ...keep]) expect(file).toContain(value);
  }
  expect(result).toEqual(before);
  return report;
}

describe('Message export privacy', () => {
  for (const account of signers) {
    for (const format of formats) it(format + ' with bare signer ' + account.slice(0,6), async () => {
      const result = await local(signRequest(format, account));
      expect(result.decoded.kind).toBe(format === 'typed' ? 'TYPED_DATA_GENERIC' : 'PERSONAL_SIGN');
      expect(result.decoded.rawPreview).toContain(account.slice(2).toUpperCase());
      check(result, [account]);
    });
    for (const batch of [false,true]) it('07 simple or batch ' + batch + ' ' + account.slice(0,6), async () => {
      const result = await local(opaqueRequest(account, batch));
      expect(result.verdict).toBe('HIGH_RISK');
      const action = batch ? result.decoded.subActions![0] : result.decoded;
      expect(action.kind).toBe('UNKNOWN_CALLDATA');
      const keep = ['0x49290c1c', other, '682499586204124'];
      check(result, [account], keep);
      const legacy = structuredClone(result);
      const nested = batch ? legacy.decoded.subActions![0] : legacy.decoded;
      nested.rawPreview = '0x49290c1c' + '0'.repeat(24) + account.slice(2) + '…';
      const report = check(legacy, [account], keep);
      expect(JSON.stringify(report)).not.toContain('rawPreview');
    });
  }
  it('omits the entire free text including third-party addresses', async () => {
    const [a] = signers;
    const text = [a, a.toUpperCase(), a.slice(2), other, a.slice(2).toUpperCase()].join(' ');
    const result = await local(signRequest('text', a, text));
    expect(JSON.stringify(check(result, [a]))).not.toContain(other);
  });
  it('omits a legacy message preview when no signer is available', async () => {
    const result = await local(signRequest('text'));
    result.request.params = [];
    delete result.request.account;
    const report = check(result, [signers[0]]);
    expect(report.decoded.rawPreview).toBeUndefined();
  });
  it('covers historical data with removed params, nested owners and an allowance owner', async () => {
    const [a,b] = signers;
    const c = '0x' + 'e47C'.repeat(10);
    const result = await local(signRequest('typed', a));
    result.request.params = [];
    result.onChain.allowanceOwner = c;
    result.decoded.rawPreview = a.slice(2) + b.slice(2) + c.slice(2) + ' ' + other;
    result.decoded.subActions = [{...result.decoded, owner:b}];
    expect(JSON.stringify(check(result, [a,b,c]))).not.toContain(other);
  });
});

for (const format of formats) it('omits free text including nested and legacy fields · '+format,async()=>{
  const marker='private-test-marker';
  const request=signRequest(format,signers[0],marker+'.invalid wants you to sign in with your Ethereum account:\n'+marker+'\nURI: https://'+marker+'.invalid/');
  if(format==='typed') {
    const typed=JSON.parse(String(request.params[1]));
    typed.primaryType=marker;
    typed.domain.verifyingContract=marker;
    typed.domain.name=marker;
    typed.message={nested:{[marker]:marker}};
    request.params[1]=JSON.stringify(typed);
  }
  const r=await local(request);
  expect(r.decoded.rawPreview).toContain(marker);
  const warnings=r.findings.map(f=>f.id);
  for(const history of [false,true]) {
    const copy=structuredClone(r);
    if(history) {
      copy.request.params=[];
      copy.decoded.subActions=[{...copy.decoded,decodedArgs:[{name:marker,type:'string',value:marker}]}];
    }
    const report=buildSanitizedReport(copy,history?'BLOCK':undefined);
    expect(report.findings.map(f=>f.id)).toEqual(warnings);
    expect(report.payloadHash).toBe(request.payloadHash);
    for(const file of [JSON.stringify(report),...(['pt-BR','en','es'] as const).map(l=>renderHtmlReport(report,l))])
      expect.soft(file.includes(marker)).toBe(false);
  }
  expect(r.decoded.rawPreview).toContain(marker);
});
