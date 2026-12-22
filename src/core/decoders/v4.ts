import { decodeAbiParameters, encodeAbiParameters, parseAbiParameters as abi, zeroAddress, type Hex, type AbiParameter } from 'viem';
import type { DecodedAction as Action } from '../types';

// Universal Router 2.1.2 only. These tuples include per-hop price bounds.
const plan = abi('bytes,bytes[]');
const single = abi('((address,address,uint24,int24,address),bool,uint128,uint128,uint256,bytes)');
const multi = abi('(address,(address,uint24,int24,address,bytes)[],uint256[],uint128,uint128)');
const settle = abi('address,uint256,bool');
const all = abi('address,uint256');
const take = abi('address,address,uint256');
const balance = 1n << 255n;

export function deployedWeth(chain?: number, router?: string) {
  const addr = router?.toLowerCase();
  if (chain === 1 && addr === '0x23617e59a5925b2a4bf75d73ff6711cd0b29de85') return '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2';
  if (chain === 42161 && addr === '0x2d01411773c8c24805306e89a41f7855c3c4fe65') return '0x82af49447d8a07e3bd95bd0d56f35241523fbab1';
}

function read<T extends readonly AbiParameter[]>(types: T, data: Hex) {
  const args = decodeAbiParameters(types, data);
  if (encodeAbiParameters(types, args as Parameters<typeof encodeAbiParameters<T>>[1]) !== data.toLowerCase()) throw Error('ABI');
  return args;
}

function action(code: string, data: Hex, owner?: string): Action {
  const a: Action = {kind:'PROTOCOL_CALL', protocolName:'Uniswap v4', owner, commandOpcode:code,
    summary:code, decodedArgs:[]};
  const field = (name:string, type:string, value:unknown) => a.decodedArgs!.push({name,type,value:String(value)});
  if (['0x06','0x07','0x08','0x09'].includes(code)) {
    const out = code === '0x08' || code === '0x09';
    const one = code === '0x06' || code === '0x08';
    a.functionName = `V4_SWAP_EXACT_${out?'OUT':'IN'}${one?'_SINGLE':''}`;
    let input: Hex, output: Hex, specified: bigint, bound: bigint;
    const hop = (i:number, currency:Hex, fee:number, spacing:number, hook:Hex, payload:Hex, price?:bigint) => {
      field(`currency[${i}]`,'address',currency);
      field(`fee[${i}]`,'uint24',fee);
      field(`tickSpacing[${i}]`,'int24',spacing);
      field(`hooks[${i}]`,'address',hook);
      if (price !== undefined) field(`minHopPriceX36[${i}]`,'uint256',price);
      if (hook !== zeroAddress || payload !== '0x') {
        a.isPartialDecode = true;
        field(`hookData[${i}]`,'bytes.length',(payload.length-2)/2);
      }
    };
    if (one) {
      const [[[c0,c1,fee,spacing,hook],forward,amount,limit,price,payload]] = read(single,data);
      if (BigInt(c0)>=BigInt(c1)) throw Error('PoolKey');
      [input,output] = forward?[c0,c1]:[c1,c0];
      specified=amount; bound=limit;
      hop(0,output,fee,spacing,hook,payload,price);
    } else {
      const [[currency,path,prices,amount,limit]]=read(multi,data);
      if (!path.length || path.length>20 || (prices.length && prices.length!==path.length)) throw Error('path');
      // Exact-output executes in reverse, starting at currencyOut.
      input=out?path[0][0]:currency;
      output=out?currency:path[path.length-1][0];
      specified=amount; bound=limit;
      path.forEach(([token,fee,spacing,hook,payload],i)=>{
        if (token === (path[i+(out?1:-1)]?.[0] ?? currency)) throw Error('path currency');
        hop(i,token,fee,spacing,hook,payload,prices[i]);
      });
    }
    if (specified === 0n) a.amountSource='open_delta';
    a.inputIsNative=input===zeroAddress;
    a.minOutputIsNative=output===zeroAddress;
    if (!a.inputIsNative) a.tokenAddress=input;
    if (!a.minOutputIsNative) a.outputTokenAddress=output;
    a.amountRaw=out?String(bound):specified?String(specified):undefined;
    a.minOutputRaw=out?(specified?String(specified):undefined):String(bound);
  } else if (code==='0x0b' || code==='0x0c') {
    const isAll=code==='0x0c';
    const [currency,amount,payer]=isAll?read(all,data):read(settle,data);
    a.functionName=isAll?'SETTLE_ALL':'SETTLE';
    a.inputIsNative=currency===zeroAddress;
    if (!a.inputIsNative) a.tokenAddress=currency;
    if (!isAll && (amount===0n || amount===balance)) a.amountSource=amount?'contract_balance':'open_delta';
    else a.amountRaw=String(amount);
    field('payerIsUser','bool',payer??true);
  } else if (['0x0e','0x0f','0x10'].includes(code)) {
    const isAll=code==='0x0f';
    const values=isAll?read(all,data):read(take,data);
    const currency=values[0];
    const dest=values.length===2?1n:values[1];
    const amount=values.length===2?values[1]:values[2];
    a.functionName=isAll?'TAKE_ALL':code==='0x10'?'TAKE_PORTION':'TAKE';
    a.recipientRole=BigInt(dest)===1n?'sender':BigInt(dest)===2n?'router':'explicit';
    a.recipient=a.recipientRole==='sender'?owner:a.recipientRole==='explicit'?String(dest):undefined;
    a.minOutputIsNative=currency===zeroAddress;
    if (!a.minOutputIsNative) a.outputTokenAddress=currency;
    if (isAll) a.minOutputRaw=String(amount);
    else if (code==='0x10') field('bips','uint256',amount);
    else if (!amount) a.amountSource='open_delta';
    else field('amount','uint256',amount);
  } else throw Error('opcode');
  a.summary=a.functionName;
  return a;
}

export function decodeV4(data:Hex,owner?:string):Action {
  const [ops,inputs]=read(plan,data);
  const count=(ops.length-2)/2;
  if (!count || count!==inputs.length) throw Error('action count');
  const unsupportedCommands:string[]=[];
  const subActions=inputs.slice(0,20).map((param,i):Action=>{
    const code='0x'+ops.slice(2+i*2,4+i*2);
    try {
      const a=action(code,param,owner);
      if (a.isPartialDecode) unsupportedCommands.push(`#${i+1} ${code} hooks`);
      return a;
    } catch {
      unsupportedCommands.push(`#${i+1} ${code}`);
      return {kind:'PROTOCOL_CALL',functionName:'V4_UNKNOWN',commandOpcode:code,isPartialDecode:true,summary:code};
    }
  });
  if (count>20) unsupportedCommands.push(`21–${count}`);
  return {kind:'PROTOCOL_CALL',protocolName:'Uniswap v4',functionName:'V4_SWAP',commandOpcode:'0x10',
    owner,commandCount:count,subActions,unsupportedCommands,isPartialDecode:true,
    parameterStatus:unsupportedCommands.length?'unverified':'decoded',summary:'V4_SWAP'};
}
