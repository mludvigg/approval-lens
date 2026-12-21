import { encodeAbiParameters as enc, encodeFunctionData, parseAbi, parseAbiParameters as abi,
  maxUint160, maxUint256, zeroAddress, type Hex } from 'viem';

import type { InspectionRequest } from '../src/core/types';

export const nowMs = Date.parse('2026-12-17T12:00:00Z');
const base:InspectionRequest={requestId:'synthetic-qa',createdAt:new Date(nowMs).toISOString(),
  origin:'https://synthetic.example',method:'eth_sendTransaction',params:[],payloadHash:'0'.repeat(64)};
export const owner = ('0x'+'1'.repeat(40)) as Hex;
export const other = ('0x'+'3'.repeat(40)) as Hex;
export const usdc = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
export const weth = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
export const arbUSDC = '0xaf88d065e77c8cc2239327c5edb3a432268e5831';
export const permit2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
export const router = '0x23617e59a5925b2a4bf75d73ff6711cd0b29de85';
export const arbRouter = '0x2d01411773c8c24805306e89a41f7855c3c4fe65';
export const flow = '0xba3cb449bd2b4adddbc894d8697f5170800eadec';
export const request = (to:Hex,data:Hex,value=0n,chainIdHex='0x1'):InspectionRequest => ({
  ...base,account:owner,chainIdHex,params:[{from:owner,to,data,value:'0x'+value.toString(16)}],
});
const app = parseAbi(['function approve(address,uint256)','function approve(address,address,uint160,uint48)']);
export const revoke = () => ({...request(usdc,encodeFunctionData({abi:app,functionName:'approve',args:[other,0n]})),origin:'https://revoke.cash'});
export function rpc(amount: bigint|null):typeof fetch {
  return async (_,init)=>{
    const {method,params}=JSON.parse(String(init?.body));
    if(method==='eth_call' && params[0].data.startsWith('0xdd62ed3e') && amount===null) return new Response('',{status:503});
    const result = method==='eth_chainId'?'0x1':method==='eth_getCode'?'0x6060':
      method==='eth_call' && params[0].data.startsWith('0xdd62ed3e')?enc(abi('uint256'),[amount!]):'0x';
    return Response.json({jsonrpc:'2.0',id:1,result});
  };
}
export const items = [{token:usdc,amount:'1200000'},{token:weth,amount:String(maxUint256)}];
export function transfers(permitted:unknown[]=items) {
  const req:InspectionRequest={...base,chainIdHex:'0x1',method:'eth_signTypedData_v4'};
  req.account=owner;
  req.params=[owner,{domain:{chainId:1,verifyingContract:permit2},primaryType:'PermitBatchTransferFrom',
    message:{permitted,spender:router,nonce:0,deadline:'1893456000'}}];
  return req;
}
export const execute = (cmd:Hex,inputs:Hex[])=>encodeFunctionData({
  abi:parseAbi(['function execute(bytes,bytes[],uint256)']),functionName:'execute',args:[cmd,inputs,1893456000n]});
export const v4 = (ops:Hex,inputs:Hex[])=>enc(abi('bytes,bytes[]'),[ops,inputs]);
export const unresolved = v4('0x060c0f',['0x','0x','0x']);
export const v4single = (out=false,hook:Hex=zeroAddress)=>enc(
  abi('((address,address,uint24,int24,address),bool,uint128,uint128,uint256,bytes)'),
  [[[usdc,weth,500,10,hook],true,out?100n:1000000n,out?1100000n:99n,0n,'0x']]);
export const route = (recipient:Hex='0x0000000000000000000000000000000000000002') => v4('0x060c0e',[
  v4single(), enc(abi('address,uint256'),[usdc,1000000n]),enc(abi('address,address,uint256'),[weth,recipient,0n])]);
export const unwrap = enc(abi('address,uint256'),['0x0000000000000000000000000000000000000001',98n]);
export function batch(arb:boolean,three:boolean):InspectionRequest {
  const token=arb?arbUSDC:usdc, to=arb?arbRouter:router, chainId=arb?'0xa4b1':'0x1';
  const end=Date.parse(arb?'2027-01-20T19:59:39Z':'2027-01-20T19:58:03Z')/1000;
  const calls=[
    {to:token,data:encodeFunctionData({abi:app,functionName:'approve',args:[permit2,maxUint256]})},
    {to:permit2,data:encodeFunctionData({abi:app,functionName:'approve',args:[token,to,maxUint160,end]})},
    // Synthetic route. The founder screenshots establish two commands, not their opcodes.
    {to,data:execute('0x100c',[unresolved,unwrap])},
  ];
  return {...base,method:'wallet_sendCalls',chainIdHex:chainId,account:owner,params:[{from:owner,chainId,calls:three?calls:calls.slice(1)}]};
}
export function createOrder(receiver:Hex=owner,buy=131839n,valid=1893456000) {
  return encodeFunctionData({abi:parseAbi(['function createOrder((address,address,uint256,uint256,bytes32,uint256,uint32,bool,int64)) payable']),
    functionName:'createOrder',args:[[usdc,receiver,135000000000000n,buy,('0x'+'a'.repeat(64)) as Hex,1000000000000n,valid,true,-7n]]});
}
