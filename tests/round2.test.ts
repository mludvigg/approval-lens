import {describe,expect,it,vi} from 'vitest';
import {type Hex} from 'viem';
import {analyzeRequest} from '../src/core/analyzer';
import {buildSanitizedReport,renderHtmlReport} from '../src/core/report';
import {hashRpcPayload} from '../src/shared/protocol';
import {request,other,nowMs} from './postHtmlFixtures';

const locales=['en','pt-BR','es'] as const;
describe('Round 2 · unknown payable calls',()=>{
  for (const account of ['0x'+ 'AbCd'.repeat(10),'0x'+ 'cAFe12b3'.repeat(5)]) {
    it('omits opaque previews from both serialized formats '+account.slice(0,6),async()=>{
      const req=request(other,('0x49290c1c'+'0'.repeat(24)+account.slice(2)+'00'.repeat(32)) as Hex,682499586204124n);
      req.account=account;
      Object.assign(req.params[0] as object,{from:account});
      req.payloadHash=await hashRpcPayload(req.method,req.params);
      const before=structuredClone(req);
      const r=await analyzeRequest(req,{nowMs});
      expect(r.verdict).toBe('HIGH_RISK');
      expect(r.decoded.kind).toBe('UNKNOWN_CALLDATA');
      expect(r.decoded.rawPreview).toBeUndefined();
      expect(r.assessment?.exposure.hasPersistentApproval).toBeUndefined();
      const html=renderHtmlReport(buildSanitizedReport(r),'pt-BR');
      expect(html).toContain('Não verificada');
      expect(html).toContain('0,000682499586204124 ETH');
      for(const preview of [(req.params[0] as {data:string}).data.slice(0,74)+'…',account,account.slice(2),'0'.repeat(24)+account.slice(2),account.slice(0,-6)+'…']){
        const action={...r.decoded,rawPreview:preview};
        const report=buildSanitizedReport({...r,decoded:{...action,subActions:[action]}},'BLOCK');
        for(const file of [JSON.stringify(report),...locales.map(locale=>renderHtmlReport(report,locale))]){
          expect(file.toLowerCase().includes(account.slice(2).toLowerCase())).toBe(false);
          for (const field of ['0x49290c1c',other,'682499586204124',req.payloadHash,'BLOCK']) expect(file).toContain(field);
        }
        expect(report.decoded.rawPreview).toBeUndefined();
        expect(report.decoded.subActions![0].rawPreview).toBeUndefined();
      }
      expect(req).toEqual(before);
    });
  }
});

import {roundOrder,roundSwap,arbWeth} from './round2Fixtures';
import {decodeUniversalRouterCommands} from '../src/core/decoders/universalRouter';
import {arbRouter,arbUSDC,owner} from './postHtmlFixtures';
import {encodeAbiParameters,parseAbiParameters} from 'viem';
import {fixture} from './htmlReportFixtures';
import {buildCompactReviewLead} from '../src/core/format';
import {rpc} from './postHtmlFixtures';
const inspect=(req:ReturnType<typeof request>)=>analyzeRequest(req,{nowMs});
describe('Round 2 · permissions and routes',()=>{
  for (const enabled of [false,true]) it('Lido keeps its own limitations and localized values, RPC '+enabled,async()=>{
    const req=fixture('CAL-LIDO');
    Object.assign(req.params[0] as object,{value:'0x'+(150000000000000n).toString(16)});
    const fetchImpl=vi.fn<typeof fetch>(async (_,init)=>{
      const {method,params}=JSON.parse(String(init?.body));
      const getter=method==='eth_call' && params[0].data==='0x5c60da1b';
      return Response.json({id:1,jsonrpc:'2.0',result:getter?'0x'+'0'.repeat(24)+'7'.repeat(40):
        method==='eth_getCode'?'0x6060':'0x'+'0'.repeat(64)});
    });
    const result=await analyzeRequest(req,{nowMs,rpcEnrichmentEnabled:enabled,abiLookupEnabled:enabled,fetchImpl});
    if(enabled){
      expect(result.onChain.proxyKind).toBe('CUSTOM_IMPL_PROXY');
      expect(fetchImpl).toHaveBeenCalledTimes(5);
    }
    if(!enabled)expect(fetchImpl).not.toHaveBeenCalled();
    for(const locale of locales){
      const html=renderHtmlReport(buildSanitizedReport(result),locale);
      expect(html).not.toMatch(/roteador|router|\(redacted\).*\(oculto\)/i);
      expect(html).toContain(locale==='en'?'Argument 1 · _referral':'Argumento 1 · _referral');
      if(locale!=='en')expect(html).not.toContain('0.00015 ETH');
    }
  });
  for(const amount of [0n,null]) it('distinguishes Aave zero from failed lookup '+amount,async()=>{
    const r=await analyzeRequest(fixture('CAL-AAVE-PERMIT'),{nowMs,rpcEnrichmentEnabled:true,fetchImpl:rpc(amount)});
    const html=renderHtmlReport(buildSanitizedReport(r),'pt-BR');
    expect(r.onChain.currentAllowanceRaw).toBe(amount?.toString());
    expect(html.replace(/<[^>]+>/g,'')).toContain(amount===null?'Indisponível':'Permissão atual0 USDC');
  });
  it('CoW ETH Flow is a chain-scoped target, independent from spender trust',async()=>{
    const req=roundOrder();
    const r=await inspect(req);
    expect(r.assessment?.counterparty).toMatchObject({classification:'RECOGNIZED_PROTOCOL_ROLE',chainScoped:true});
    expect(r.verdict).toBe('REVIEW_NEEDED');
    const html=renderHtmlReport(buildSanitizedReport(r),'pt-BR');
    expect(html).toContain('0,114697 USDC');
    expect(html).toContain('68455');
    expect(html).not.toMatch(/roteador|\(redacted\)|0\.0001365 ETH|Com prazo/);
    for(const invalid of [{...req,chainIdHex:'0xa4b1'},{...req,params:[{...req.params[0] as object,to:other}]}]){
      const bad=await inspect(invalid);
      expect(bad.assessment?.counterparty.chainScoped).toBe(false);
      expect(bad.verdict).toBe('HIGH_RISK');
    }
  });
  for(const value of ['1000000','1200000','202821',String(2n**256n-1n)])it('separates submission and allowance '+value,async()=>{
    const req=fixture(value==='1000000'?'CAL-AAVE-PERMIT':'CAL-COW-PERMIT');
    (req.params[1] as {message:{value:string}}).message.value=value;
    const r=await inspect(req);
    const unlimited=value.length>10;
    expect(r.verdict).toBe(unlimited?'HIGH_RISK':'REVIEW_NEEDED');
    for(const locale of locales){
      const html=renderHtmlReport(buildSanitizedReport(r),locale);
      expect(html).toMatch(unlimited?/future balances|saldos futuros/i:/exhausted|esgotar o limite|agotar el límite/i);
      expect(html).not.toMatch(/até o uso|hasta su uso|until used|until spent/i);
      expect(/Partial approval|Aprovação parcial|Aprobación parcial/i.test(html)).toBe(unlimited);
      if(locale!=='en') expect(html).not.toContain('(redacted)');
      if (value==='202821') expect(html).toContain(locale==='en'?'0.202821':'0,202821');
    }
  });
  it('keeps noncanonical V3 parameters separate from unsupported opcodes',()=>{
    const path=(arbUSDC+'0001f4'+arbWeth.slice(2)) as Hex;
    const input=encodeAbiParameters(parseAbiParameters('address,uint256,uint256,bytes,bool,uint256[]'),
      [owner,1439396n,0n,path,true,[1n,2n]]);
    const decoded=decodeUniversalRouterCommands({commandsHex:'0x00',inputs:[input],chainId:42161,routerAddress:arbRouter});
    expect(decoded.subActions[0].parameterStatus).toBe('unverified');
    expect(decoded.unsupportedCommands).toEqual([]);
    expect(decoded.primaryMinOutputRaw).toBeUndefined();
  });
  for (const mode of ['05a','05b','05c','06a'] as const) for(const suffix of [false,true])
    it(mode+' • declared constraints and outer encoding, suffix '+suffix,async()=>{
      const r=await inspect(roundSwap(mode,suffix));
      const route=mode==='05a'?r.decoded:r.decoded.subActions!.at(-1)!;
      expect(r.verdict).toBe(mode==='05a'?'REVIEW_NEEDED':'HIGH_RISK');
      expect(route.unsupportedCommands??[]).toEqual([]);
      expect(route.outerEncoding).toBe(suffix?'non_canonical':'canonical');
      expect(route.minOutputIsNative).toBe(suffix||mode==='06a'?undefined:mode!=='05a');
      const amount={'05a':'1,025499 USDC','05b':'0,000817131382601058 ETH','05c':'0,000932431463286898 ETH','06a':'0,000933174917228793 ETH'}[mode];
      const html=renderHtmlReport(buildSanitizedReport(r,'BLOCK'),'pt-BR');
      for (const text of [html,buildCompactReviewLead(r,'pt-BR')]){
        expect(text).toContain(amount);
        expect(text).toContain('0x1111');
        expect(text).not.toMatch(/execute ABI|\(redacted\)|ponte|rede de destino|entrada da troca · desconhecido/i);
        if(mode==='05c'||mode==='06a')expect(text).toContain('0 WETH');
        if(mode==='06a')expect(text).toContain('SWEEP');
      }
      if(mode==='05c')expect(html).toContain('5 endereços');
      if(mode==='05b'){
        expect(html).toContain('3.1.2.');
        expect(r.assessment?.exposure.deadline).toBeUndefined();
        expect(r.assessment?.exposure.grants?.[1].deadline).toBe(r.decoded.subActions![1].deadline);
      }
    });
});
