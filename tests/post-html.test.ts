import {describe,it,expect} from 'vitest';
import {encodeAbiParameters as enc,parseAbiParameters as abi,zeroAddress,type Hex} from 'viem';
import {analyzeRequest} from '../src/core/analyzer';
import {buildPlainEnglishSummary as summary,buildCompactReviewLead as lead,resolveFocalMeasure as focal,formatCurrentOnChainAllowance as current} from '../src/core/format';
import {buildSanitizedReport,renderHtmlReport} from '../src/core/report';
import {fixture} from './htmlReportFixtures';
import {batch,transfers,items,nowMs,other,owner,usdc,weth,arbUSDC,router,arbRouter,request,revoke,rpc,execute,v4,route,v4single,unwrap,unresolved,flow,createOrder} from './postHtmlFixtures';

const inspect = (req:ReturnType<typeof request>)=>analyzeRequest(req,{nowMs});
const html = (result:Awaited<ReturnType<typeof inspect>>)=>renderHtmlReport(buildSanitizedReport(result,'BLOCK'),'pt-BR');
describe('Founder QA with offline inputs',()=>{
  it('separates active allowance, zero request and conditional effect, including after a block',async()=>{
    const local=await inspect(revoke());
    expect(local.verdict).toBe('UNDERSTOOD');
    expect(current(local)).toContain('Not queried');
    expect(local.assessment?.counterparty).toMatchObject({address:other,classification:'UNVERIFIED_EXTERNAL'});
    for(const amount of [66000000n,0n,null]){
      const r=await analyzeRequest(revoke(),{nowMs,rpcEnrichmentEnabled:true,fetchImpl:rpc(amount)});
      expect(current(r)).toContain(amount===null?'Unavailable':amount===0n?'0 USDC':'66 USDC');
      expect(lead(r,'pt-BR')).toContain('Se confirmada com sucesso');
      expect(html(r)).toContain('Se confirmada com sucesso');
      expect(html(r)).not.toContain('No ongoing permission');
      r.onChain.allowanceSpender=owner;
      expect(current(r)).toContain('Unavailable');
    }
    expect(html(local)).toContain('Não consultada');
  });
  it('does not bind a reading to another account or chain',async()=>{
    for(const req of [{...revoke(),account:other},{...revoke(),chainIdHex:'0xa4b1'}]){
      const r=await analyzeRequest(req,{nowMs,rpcEnrichmentEnabled:true,fetchImpl:rpc(66000000n)});
      expect(r.onChain.currentAllowanceRaw).toBeUndefined();
    }
  });
  for(const list of [items,[...items].reverse(),[items[0],items[0],{token:other,amount:'987654321'}]]){
    it('keeps SignatureTransfer items distinct '+list.map(x=>x.token.slice(0,6)),async()=>{
      const r=await inspect(transfers(list));
      expect(r.decoded.amountRaw).toBeUndefined();
      expect(r.decoded.subActions?.map(a=>a.amountRaw)).toEqual(list.map(x=>x.amount));
      expect(r.assessment?.exposure.classification).toBe('ONE_TIME_PERMIT');
      expect(r.assessment?.exposure.tokenSymbol).toBeUndefined();
      expect(summary(r,'pt-BR')).toContain('1,2 USDC');
      expect(summary(r,'pt-BR')).toContain('uso único');
      expect(html(r)).not.toContain('USDC sem limite');
      if(list.length===2) {
        expect(focal(r).value).toMatch(/Unlimited WETH/i);
        expect(html(r)).toContain('WETH sem limite');
      }else expect(html(r)).toContain('987654321');
      expect(JSON.stringify(buildSanitizedReport(r))).not.toContain(owner);
    });
  }
  it('marks malformed rows and keeps valid warnings',async()=>{
    const r=await inspect(transfers([null,items[1],{token:usdc,amount:'-1'}]));
    expect(r.decoded.isPartialDecode).toBe(true);
    expect(r.verdict).toBe('HIGH_RISK');
    expect(r.findings.some(f=>f.id==='PERMIT2_UNLIMITED')).toBe(true);
    expect(html(r)).toContain('WETH sem limite');
  });
  for(const arb of [true,false])for(const three of [true,false]){
    it(`keeps the real chain and grant count arb=${arb} three=${three}`,async()=>{
      const r=await inspect(batch(arb,three));
      expect(r.verdict).toBe('HIGH_RISK');
      expect(r.findings.filter(f=>f.severity==='HIGH')).toHaveLength(three?2:1);
      const calls=r.decoded.subActions!;
      expect(calls).toHaveLength(three?3:2);
      expect(calls.at(-1)?.commandCount).toBe(2);
      expect(calls.at(-1)?.minOutputIsNative).not.toBe(true);
      expect(calls.at(-1)?.recipient).toBeUndefined();
      expect(calls.at(-2)?.tokenAddress?.toLowerCase()).toBe(arb?arbUSDC:usdc);
      expect(calls.at(-2)?.spender?.toLowerCase()).toBe(arb?arbRouter:router);
      expect(lead(r,'pt-BR')).toContain(arb?'19:59:39':'19:58:03');
      expect(lead(r).includes('ERC-20')).toBe(three);
      expect(lead(r)).not.toMatch(/destination network|bridge/i);
      expect(html(r)).toContain('EIP-5792');
      expect(r.networkLog.every(e=>e.status==='skipped')).toBe(true);
    });
  }
  it('keeps full ETH precision and three unresolved V4 actions',async()=>{
    const r=await inspect(request(router,execute('0x10',[unresolved]),682499586204124n));
    expect(r.verdict).toBe('REVIEW_NEEDED');
    expect(r.decoded.selector).toBe('0x3593564c');
    expect(r.decoded.subActions?.[0].unsupportedCommands).toHaveLength(3);
    expect(html(r)).toContain('0,000682499586204124');
    expect(lead(r)).not.toMatch(/bridge|destination network/i);
  });
  it('ties the ETH bound only to a verified WETH take and final mandatory unwrap',async()=>{
    const r=await inspect(request(router,execute('0x100c',[route(),unwrap])));
    expect(r.decoded).toMatchObject({minOutputRaw:'98',minOutputIsNative:true,recipient:owner});
    expect(r.decoded.subActions?.[0].subActions?.map(a=>a.functionName)).toEqual(['V4_SWAP_EXACT_IN_SINGLE','SETTLE_ALL','TAKE']);
    expect(html(r)).toContain('0,000000000000000098');
    for(const data of [execute('0x108c',[route(),unwrap]),execute('0x100c',[route(other),unwrap]),execute('0x100c',[unresolved,unwrap])]){
      const result=await inspect(request(router,data));
      expect(result.decoded.minOutputIsNative).not.toBe(true);
    }
  });
  it('distinguishes exact-out, hook data, wrong deployment and invalid lengths',async()=>{
    const data=execute('0x10',[v4('0x08',[v4single(true,other)])]);
    const r=await inspect(request(router,data));
    expect(r.decoded.subActions?.[0].subActions?.[0]).toMatchObject({amountRaw:'1100000',minOutputRaw:'100',functionName:'V4_SWAP_EXACT_OUT_SINGLE'});
    expect(html(r)).toContain(other);
    for(const req of [request(other,data),request(router,data,0n,'0xa4b1'),request(router,execute('0x10',[v4('0x060c',[v4single()])]))]){
      expect((await inspect(req)).decoded.unsupportedCommands?.length).toBeGreaterThan(0);
    }
  });
  for(const out of [true,false])it('validates multihop input order '+out,async()=>{
    const path = enc(abi('(address,(address,uint24,int24,address,bytes)[],uint256[],uint128,uint128)'),
      [[out?weth:usdc,[[out?usdc:other,500,10,zeroAddress,'0x'],[out?other:weth,500,10,zeroAddress,'0x']],[],100n,90n]]);
    const r=await inspect(request(router,execute('0x10',[v4(out?'0x09':'0x07',[path])])));
    const action=r.decoded.subActions?.[0].subActions?.[0];
    expect(action?.functionName).toBe(out?'V4_SWAP_EXACT_OUT':'V4_SWAP_EXACT_IN');
    expect(action?.tokenAddress?.toLowerCase()).toBe(usdc);
    expect(action?.outputTokenAddress?.toLowerCase()).toBe(weth);
  });
  it('gates the payable native order and redacts the tuple beneficiary',async()=>{
    const data=createOrder(), value=136000000000000n;
    expect(data.slice(0,10)).toBe('0x322bba21');
    const r=await inspect(request(flow,data,value));
    expect(r.verdict).toBe('REVIEW_NEEDED');
    expect(r.decoded.functionName).toBe('CoWSwapEthFlow.createOrder');
    expect(html(r)).toContain('0,131839 USDC');
    expect(html(r)).toContain('quoteId');
    expect(html(r)).not.toContain(owner);
    expect(JSON.stringify(buildSanitizedReport(r))).not.toContain(owner);
    for(const req of [request(flow,data,value,'0xa4b1'),request(other,data,value),request(flow,data.slice(0,-2) as Hex,value),request(flow,`${data}00`,value)]){
      const opaque=await inspect(req);
      expect(opaque.verdict).toBe('HIGH_RISK');
      expect(opaque.decoded.kind).toBe('UNKNOWN_CALLDATA');
    }
    for(const [calldata,eth] of [[createOrder(other),value],[createOrder(owner,0n),value],[data,1n]] as const)
      expect((await inspect(request(flow,calldata,eth))).verdict).toBe('HIGH_RISK');
    expect((await inspect(request(flow,createOrder(owner,1n,100),value))).findings.some(f=>f.id==='PERMISSION_ALREADY_EXPIRED')).toBe(true);
  });
  it('retains permit calibration and avoids implying that a later action was inspected',async()=>{
    const req=fixture('CAL-COW-PERMIT');
    const full=await inspect(req);
    expect(full.verdict).toBe('HIGH_RISK');
    expect(html(full)).toContain('Aprovação parcial');
    (req.params[1] as {message:{value:string}}).message.value='1200000';
    const small=await inspect(req);
    expect(small.verdict).toBe('REVIEW_NEEDED');
    expect(lead(small,'pt-BR')).toContain('1,2 USDC');
    expect((await inspect(fixture('CAL-AAVE-PERMIT'))).verdict).toBe('REVIEW_NEEDED');
    const lido=await inspect(fixture('CAL-LIDO'));
    expect(summary(lido,'pt-BR')).toContain('0,00013 ETH');
    expect(summary(lido,'pt-BR')).not.toMatch(/Stake native|router|roteador/i);
  });
});

describe('evidence and boundary cases',()=>{
  it('does not expose a nested owner in arguments, audit, metadata or encoded addresses',async()=>{
    const r=await inspect(request(flow,createOrder(),136000000000000n));
    const secret=owner+' https://rpc.example/private?key=secret#abc';
    r.request.walletName=secret;
    r.networkLog.push({status:'error',target:secret,purpose:'Check public implementation() proxy getter',detail:secret,timestamp:r.request.createdAt});
    r.decoded.subActions=[{kind:'PROTOCOL_CALL',summary:secret,recipient:owner,targetContract:owner,
      decodedArgs:[{name:secret,type:'bytes32',value:'0x'+'0'.repeat(24)+owner.slice(2)}]}];
    for(const locale of ['en','pt-BR','es'] as const) {
      const report=buildSanitizedReport(r);
      for (const output of [JSON.stringify(report),renderHtmlReport(report,locale)]) {
        expect(output).not.toContain(owner.slice(2));
        expect(output).not.toMatch(/private\?key=secret|#abc/);
      }
      expect(renderHtmlReport(report,locale)).toContain('implementation()');
    }
  });
  it('keeps balances, open deltas, portion, and unsupported wrap distinct',async()=>{
    const full=enc(abi('address,uint256,bool'),[usdc,1n<<255n,false]);
    const portion=enc(abi('address,address,uint256'),[weth,owner,25n]);
    const plan=v4('0x0b1015',[full,portion,'0x']);
    const r=await inspect(request(router,execute('0x90',[plan])));
    const group=r.decoded.subActions![0];
    expect(group.conditional).toBe(true);
    expect(group.subActions![0].amountSource).toBe('contract_balance');
    expect(group.subActions![1].decodedArgs).toContainEqual({name:'bips',type:'uint256',value:'25'});
    expect(group.unsupportedCommands).toEqual(['#3 0x15']);
    expect(r.decoded.minOutputRaw).toBeUndefined();
    const invalid=await inspect(request(router,execute('0x0f',[unwrap])));
    expect(invalid.decoded.unsupportedCommands).toContain('0x0f');
  });
  it('keeps bound units, recipient and exact-out maximum distinct for a verified take',async()=>{
    const data=v4('0x080c0f',[v4single(true),enc(abi('address,uint256'),[usdc,1100000n]),
      enc(abi('address,uint256'),[weth,99n])]);
    const r=await inspect(request(router,execute('0x10',[data])));
    expect(r.decoded.recipient).toBe(owner);
    expect(html(r)).toContain('Entrada máxima');
    expect(html(r)).toContain('1,1 USDC');
    expect(html(r)).toContain('0,0000000000000001 WETH');
  });
  it('separates missing spender and invalid amounts from valid batch items',async()=>{
    const req=transfers([{token:other,amount:'0'},items[1],{token:usdc,amount:Number.MAX_VALUE}]);
    delete (req.params[1] as {message:{spender?:string}}).message.spender;
    const r=await inspect(req);
    expect(r.decoded.isPartialDecode).toBe(true);
    expect(r.decoded.subActions?.[0].decimalSource).toBe('unknown');
    expect(r.decoded.subActions?.[2].amountRaw).toBeUndefined();
    expect(r.findings.some(f=>f.id==='PERMIT2_UNLIMITED')).toBe(true);
  });
  it('preserves the Revoke read boundary before masking similar owners',async()=>{
    const r=await analyzeRequest(revoke(),{nowMs,rpcEnrichmentEnabled:true,fetchImpl:rpc(66000000n)});
    r.onChain.allowanceOwner=owner.slice(0,8)+'2'.repeat(30)+owner.slice(-4);
    expect(current(r)).toContain('Unavailable');
    expect(html(r)).not.toContain('66 <em>USDC');
  });
  it('attributes the token and current allowance independently of a known spender',async()=>{
    const r=await inspect(request(usdc,('0x095ea7b3'+enc(abi('address,uint256'),[router,0n]).slice(2)) as Hex));
    expect(r.assessment?.counterparty.address?.toLowerCase()).toBe(router);
    expect(r.verdict).toBe('UNDERSTOOD');
  });
});

describe('cross-surface evidence',()=>{
  it('never promotes an ambiguous router plan into the final output',async()=>{
    const good=execute('0x100c',[route(),unwrap]);
    for(const data of [`${good}00` as Hex,execute('0x100c0b',[route(),unwrap,unwrap]),execute('0x900c',[route(),unwrap])]){
      const r=await inspect(request(router,data));
      expect(r.decoded.minOutputIsNative).not.toBe(true);
      expect(r.decoded.recipient).toBeUndefined();
    }
  });
  it('reports the amount for the specific leg and never implies a standing permit from a one-time signature',async()=>{
    const req=batch(false,false);
    const p=req.params[0] as {calls:{data:string}[]};
    p.calls[1].data=execute('0x100c',[route(),unwrap]);
    const r=await inspect(req);
    expect(lead(r,'pt-BR')).toContain('1 USDC');
    expect(lead(r,'pt-BR')).toContain('0,000000000000000098 ETH');
    expect(lead(r,'pt-BR')).toContain('WETH');
    expect(lead(r,'pt-BR')).not.toContain('ERC-20');
    expect(html(r)).toContain('0,000000000000000098 ETH');
    expect(html(r)).toContain('Permissões solicitadas');
  });
  it('keeps high-risk coverage for a missing or invalid nonce and verifies exact metadata per item',async()=>{
    const req=transfers();
    (req.params[1] as {message:{nonce:number}}).message.nonce=-1;
    const r=await inspect(req);
    expect(r.decoded.isPartialDecode).toBe(true);
    expect(r.decoded.subActions?.map(a=>[a.tokenDecimals,a.decimalSource])).toEqual([[6,'local_registry'],[18,'local_registry']]);
    expect(r.verdict).toBe('HIGH_RISK');
    expect(html(r)).not.toContain('não identifica a qual token');
  });
});
