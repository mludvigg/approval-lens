import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeRequest } from '../src/core/analyzer';
import { buildSanitizedReport, renderHtmlReport, type SanitizedReport } from '../src/core/report';
import { CALIBRATION_CORPUS } from '../src/benchmark/calibration';
import { batchRequest, fixture, sampleReports } from './htmlReportFixtures';
import type { DecodedAction } from '../src/core/types';

const locales = ['en','pt-BR','es'] as const;
let samples: Awaited<ReturnType<typeof sampleReports>>;
const get = (name:string) => structuredClone(samples.find(s=>s.name===name)!.report);
const panel = (r:SanitizedReport) => renderHtmlReport(r).split('class="panel"')[1].split('class="why"')[0];
beforeAll(async()=>{ samples = await sampleReports(); });

describe('Offline report contract',()=>{
  for(const locale of locales) {
    it(`preserves decisions, identifiers, findings, evidence and redaction in ${locale}`,()=>{
      expect(samples).toHaveLength(7);
      for(const {report} of samples) {
        const json = JSON.stringify(report);
        const html = renderHtmlReport(JSON.parse(json),locale);
        expect(html).toEqual(renderHtmlReport(report,locale));
        expect(JSON.stringify(report)).toBe(json);
        expect(html).toContain(`lang="${locale}"`);
        for(const value of [report.schema,report.payloadHash,report.verdict,report.origin,
          report.method,report.generatedAt,report.reputationVersion,...report.findings.map(f=>f.id)]) {
          expect(html).toContain(value);
        }
        if (report.decision) expect(html).toContain(report.decision);
        expect(html).not.toContain(fixture('CAL-AAVE-PERMIT').account);
        expect(html.match(/<tr>/g)?.length).toBe(report.networkLog.length+1);
        expect(html).toContain("default-src 'none'");
        expect(html).toContain("connect-src 'none'");
        expect(html).not.toMatch(/<(?:script|iframe|form|link|img|object)\b|\s(?:src|href|onload)=|@import|url\s*\(/i);
        expect(html.match(/<details>/g)).toHaveLength(3);
        expect(html).toContain('::details-content');
        expect(html).toContain('type="checkbox"');
      }
    });
  }

  it('matches the approved allowance comparison without carrying over prototype data',()=>{
    const aave = get('aave');
    const pt = renderHtmlReport(aave,'pt-BR');
    expect(pt).toContain('0 <em>USDC</em>');
    expect(pt).toContain('1 <em>USDC</em>');
    expect(pt).toContain('Aave v3 Pool');
    expect(pt).toContain('Contrato do USDC atualizável');
    expect(pt).toContain('Revisão necessária');
    expect(pt).toContain('Bloqueada');
    expect(pt).toContain('Prazo da assinatura');
    expect(pt).toContain('Consultas externas executadas · 9');
    expect(pt).not.toContain('813df128e17819ae');
    for(const changed of [{allowanceOwner:'other'}, {allowanceSpender:'other'}, {allowanceToken:'other'}, {chainId:42161}, {currentAllowanceRaw:undefined}]) {
      expect(panel({...aave,onChain:{...aave.onChain,...changed}})).toContain('Unknown');
    }
    expect(renderHtmlReport(get('lido'),'es')).toContain('0,00013');
    expect(renderHtmlReport(get('uniswap'),'pt-BR')).toContain('29,5');
    expect(renderHtmlReport(get('unknown'),'es')).toContain('Sin analizar');
    expect(renderHtmlReport(get('malicious'),'es')).toContain('Indicador malicioso conocido');
    expect(renderHtmlReport(get('unlimited'))).toContain('Unlimited');
    expect(renderHtmlReport(get('lido'))).not.toContain('Aave');
  });

  it('keeps the risk classification independent of all three possible decision states',()=>{
    const sample = get('unknown');
    for(const [decision,phrase] of [['BLOCK','Blocked'],['ALLOW','Signing, broadcast and execution are unconfirmed'],[undefined,'Decision unrecorded']] as const){
      const html = renderHtmlReport({...sample,decision});
      expect(html).toContain(phrase);
      expect(html).toContain('UNANALYZED');
      expect(html).not.toContain('KNOWN_MALICIOUS');
    }
  });

  it('keeps individual Permit2 quantities, spenders and expiry times even when nested',()=>{
    const report = get('permit2-batch');
    const [first,second] = report.decoded.subActions!;
    second.spender = '0x'+'7'.repeat(40);
    const html = renderHtmlReport(report,'pt-BR');
    const [one,two] = html.split('<ol class="items">')[1].split('</ol>')[0].split('</li>');
    expect(one).toContain('1,234567 USDC');
    expect(one).toContain('02/01/2030');
    expect(one).toContain(first.spender);
    expect(one).not.toContain(second.spender);
    expect(two).toContain('WETH sem limite');
    expect(two).toContain('04/01/2030');
    expect(two).toContain(second.spender);
    expect(html).not.toContain('USDC sem limite');
    const nested = renderHtmlReport({...report,decoded:{kind:'MULTICALL',summary:'batch',subActions:[report.decoded]}});
    for(const item of [first,second]) for(const key of ['tokenAddress','spender','amountRaw','deadline','sigDeadline'] as const)
      expect(nested).toContain(item[key]);
  });

  it('discloses loss of batch detail without treating a batch-wide unlimited flag as the first token limit',async()=>{
    const req = batchRequest();
    const data = req.params[1] as {primaryType:string; message:Record<string,unknown>};
    data.primaryType='PermitBatchTransferFrom';
    // SignatureTransfer uses uint256, unlike the uint160 AllowanceTransfer fixture.
    (data.message.details as {amount:string}[])[1].amount = String((1n << 256n) - 1n);
    data.message={permitted:data.message.details, spender:data.message.spender,deadline:'1893456000',nonce:1};
    const report = buildSanitizedReport(await analyzeRequest(req));
    expect(report.decoded.kind).toBe('PERMIT2_TRANSFER_FROM');
    expect(report.decoded.isUnlimited).toBe(true);
    expect(report.decoded.subActions).toHaveLength(2);
    expect(renderHtmlReport(report)).not.toContain('Only partial batch data');
    // Reproduce a v1 export made before per-item SignatureTransfer decoding.
    const first = report.decoded.subActions![0];
    report.decoded = {...report.decoded,subActions:undefined,amountRaw:first.amountRaw,tokenAddress:first.tokenAddress};
    const html = renderHtmlReport(report);
    expect(html).toContain('Only partial batch data');
    expect(panel(report)).not.toContain('Unlimited');
    expect(html).toContain('1234567');
    expect(html).not.toContain('Unlimited USDC');
  });

  it('keeps missing units unknown and large integers exact',()=>{
    const report=get('unknown');
    report.decoded={kind:'ERC20_TRANSFER',summary:'',amountRaw:'123456789012345678901234567891',tokenAddress:'0x'+'3'.repeat(40)};
    expect(panel(report)).toContain('raw units');
    report.onChain.tokenDecimals=18;
    report.onChain.tokenSymbol='XYZ';
    expect(panel(report)).toContain('123,456,789,012.345678901234567891');
    report.decoded.amountRaw=undefined;
    expect(panel(report)).not.toContain('0 <em>');
  });

  it('escapes metadata, labels, nested values, provider logs and diagnostics as inert text',()=>{
    const r=get('unknown');
    const attack='</style><script>alert(1)</script><img src=x onerror="alert(2)">&';
    r.walletName=attack;
    r.decoded.rawPreview=attack;
    r.decoded.decodedArgs=[{name:attack,type:attack,value:attack}];
    r.findings.push({id:attack,source:'local_decoder',severity:'HIGH',title:attack,explanation:attack,details:{[attack]:attack}});
    r.networkLog.push({target:attack,purpose:attack,status:'error',detail:attack,timestamp:r.generatedAt});
    r.limitations.push(attack);
    for(const locale of locales) {
      const html = renderHtmlReport(r,locale);
      expect(html).not.toContain('<script');
      expect(html).not.toContain('<img');
      expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
      expect(html).toContain('&quot;alert(2)&quot;&gt;&amp;');
    }
  });

  it('exercises the full calibration corpus in all three locales',async()=>{
    for(const {request} of CALIBRATION_CORPUS) {
      const report = buildSanitizedReport(await analyzeRequest(request,{nowMs:Date.parse(request.createdAt)}));
      for(const locale of locales) {
        const html = renderHtmlReport(report,locale);
        expect(html).toContain(report.verdict);
        expect(html).not.toMatch(/>undefined<|>NaN<|\[object Object\]/);
      }
    }
  });

  it('distinguishes revocations, NFTs, staking, lending, transfers, deployments and bridges',()=>{
    const cases:[Partial<DecodedAction>,string][] = [
      [{kind:'ERC20_APPROVE',amountRaw:'0'},'Permission revocation'],
      [{kind:'NFT_SET_APPROVAL_FOR_ALL',approved:false},'Permission revocation'],
      [{kind:'NFT_SET_APPROVAL_FOR_ALL',approved:true},'Entire collection'],
      [{kind:'NATIVE_TRANSFER',amountRaw:'123'},'0.000000000000000123'],
      [{kind:'PROTOCOL_CALL',functionName:'stETH.submit(address)'},'Staking request'],
      [{kind:'PROTOCOL_CALL',functionName:'Aave.supply(address,uint256,address,uint16)'},'Lending interaction'],
      [{kind:'CONTRACT_DEPLOYMENT',bytecodeBytes:321},'321 <em>bytes'],
      [{kind:'PROTOCOL_CALL',bridgeDetails:{bridgeProtocol:'Across',destinationKnown:false}},'Destination delivery and execution are unverified'],
    ];
    for(const [action,label] of cases) {
      const r=get('unknown');
      r.decoded={kind:'UNKNOWN_CALLDATA',summary:'',...action};
      expect(renderHtmlReport(r)).toContain(label);
    }
  });
});
