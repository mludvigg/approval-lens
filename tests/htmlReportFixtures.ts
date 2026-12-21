import { encodeAbiParameters, maxUint160 } from 'viem';
import { CALIBRATION_CORPUS } from '../src/benchmark/calibration';
import { analyzeRequest } from '../src/core/analyzer';
import { buildSanitizedReport } from '../src/core/report';
import { hashRpcPayload } from '../src/shared/protocol';
import type { UserDecision } from '../src/core/types';

export const fixture = (id:string) => structuredClone(CALIBRATION_CORPUS.find(x=>x.id===id)!.request);
const zero = '0x'+'0'.repeat(64);
// Simulate a matching network and token proxy without contacting any provider.
const rpc: typeof fetch = async (_, init) => {
  const {method, params} = JSON.parse(String(init?.body));
  let result = zero;
  if (method === 'eth_chainId') result = '0x1';
  if (method === 'eth_getCode') result = '0x6060';
  if (method === 'eth_getStorageAt' && params[1].startsWith('0x7050c9e0'))
    result = '0x' + '0'.repeat(24) + '9'.repeat(40);
  if (method === 'eth_call' && params[0].data === '0x95d89b41')
    result = encodeAbiParameters([{type:'string'}],['USDC']);
  if (method === 'eth_call' && params[0].data === '0x313ce567')
    result = encodeAbiParameters([{type:'uint8'}],[6]);
  return Response.json({jsonrpc:'2.0', id:1,result});
};

export function batchRequest() {
  const req = fixture('CAL-AAVE-PERMIT');
  req.origin = 'https://batch.example';
  req.params = [req.account, {
    primaryType:'PermitBatch',
    domain:{chainId:1,verifyingContract:'0x000000000022d473030f116ddee9f6b43ac78ba3'},
    message:{
      spender:'0x23617e59a5925b2a4bf75d73ff6711cd0b29de85', sigDeadline:'1893456000',
      details:[
        {token:'0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',amount:'1234567',expiration:'1893542400',nonce:0},
        {token:'0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2',amount:maxUint160.toString(),expiration:'1893715200',nonce:1},
      ],
    },
  }];
  return req;
}
export async function sampleReports(postQA=false) {
  const permit = fixture('CAL-AAVE-PERMIT');
  permit.origin = 'https://app.aave.com';
  const staking = fixture('CAL-LIDO');
  staking.origin = 'https://stake.lido.fi';
  const opaque = fixture('CAL-AMB-02');
  opaque.origin = 'https://unknown.example';
  const malicious = fixture('CAL-ATK-02');
  malicious.origin = 'https://malicious-fixture.example';
  const cases: [string,typeof permit, UserDecision?][] = [
    ['aave',permit,'BLOCK'], ['lido',staking,'ALLOW'], ['uniswap',fixture('CAL-AMB-05')],
    ['unlimited',fixture('CAL-DEFI-04'),'BLOCK'], ['permit2-batch',batchRequest(),'BLOCK'],
    ['malicious',malicious,'BLOCK'], ['unknown',opaque],
  ];
  let allowanceRpc:typeof fetch|undefined;
  if (postQA) {
    const qa=await import('./postHtmlFixtures');
    allowanceRpc=qa.rpc(66000000n);
    const capped=fixture('CAL-COW-PERMIT');
    (capped.params[1] as {message:{value:string}}).message.value='1200000';
    cases.push(['revoke',qa.revoke(),'BLOCK'],['eth-batch',qa.batch(false,true),'BLOCK'],
      ['arb-batch',qa.batch(true,false),'BLOCK'],['signature-transfer',qa.transfers(),'BLOCK'],
      ['cow-eth',qa.request(qa.flow,qa.createOrder(),136000000000000n),'BLOCK'],
      ['cow-capped',capped],['cow-unlimited',fixture('CAL-COW-PERMIT'),'BLOCK'],
      ['v4-partial',qa.request(qa.router,qa.execute('0x10',[qa.unresolved]),682499586204124n)],
      ['v4-unwrap',qa.request(qa.router,qa.execute('0x100c',[qa.route(),qa.unwrap]))]);
  }
  return Promise.all(cases.map(async ([name,req,decision])=>{
    req.payloadHash = await hashRpcPayload(req.method,req.params);
    const result = await analyzeRequest(req,{nowMs:Date.parse(req.createdAt),rpcEnrichmentEnabled:name==='aave'||name==='revoke',fetchImpl:name==='revoke'?allowanceRpc:rpc});
    return {name,report:buildSanitizedReport(result,decision)};
  }));
}
