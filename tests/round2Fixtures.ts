import {encodeAbiParameters as enc, parseAbiParameters as abi, zeroAddress,type Hex} from 'viem';
import {batch,request,execute,v4,owner,router,usdc,arbUSDC,flow,createOrder} from './postHtmlFixtures';

export const arbWeth='0x82af49447d8a07e3bd95bd0d56f35241523fbab1';
const routerRecipient='0x0000000000000000000000000000000000000002';
export function v4Plan(nativeIn:boolean,recipient:Hex=owner,ethMinimum=817131382601058n){
  const input=nativeIn?zeroAddress:usdc, output=nativeIn?usdc:zeroAddress;
  const amount=nativeIn?682499586204124n:1233687n;
  return v4('0x0b060e',[
    enc(abi('address,uint256,bool'),[input,amount,!nativeIn]),
    enc(abi('((address,address,uint24,int24,address),bool,uint128,uint128,uint256,bytes)'),
      [[[zeroAddress,usdc,500,10,zeroAddress],nativeIn,amount,nativeIn?1025499n:ethMinimum,0n,'0x']]),
    enc(abi('address,address,uint256'),[output,recipient,0n]),
  ]);
}
export function roundSwap(mode:'05a'|'05b'|'05c'|'06a',suffix:boolean|22=false){
  const arb=mode==='05c'||mode==='06a', sweep=mode==='06a';
  const path=(arbUSDC+'0001f4'+arbWeth.slice(2)) as Hex;
  const swap=enc(abi('address,uint256,uint256,bytes,bool,uint256[]'),[routerRecipient,1439396n,0n,path,true,[]]);
  const unwrap=enc(abi('address,uint256'),[owner,sweep?933174917228793n:suffix===22?959678796171305n:932431463286898n]);
  const sweepData=enc(abi('address,address,uint256'),[zeroAddress,owner,0n]);
  const data=(execute(arb?sweep?'0x000c04':'0x000c':'0x10',
    arb?sweep?[swap,unwrap,sweepData]:[swap,unwrap]:[v4Plan(mode==='05a',owner,suffix===22?841093301474795n:undefined)])+
    (suffix===22?'fa'.repeat(22):suffix?'12345678':'')) as Hex;
  if (mode==='05a') return request(router,data,682499586204124n);
  const req=batch(arb,!arb);
  const calls=(req.params[0] as {calls:{data:string}[]}).calls;
  calls[calls.length-1].data=data;
  return req;
}
export function roundOrder(){
  const data=createOrder(owner,114697n,1797893855);
  const words=data.slice(10).match(/.{64}/g)!;
  words[2]=(136500000000000n).toString(16).padStart(64,'0');
  words[5]=words[7]='0'.repeat(64);
  const req=request(flow,('0x322bba21'+words.join('')) as Hex,136500000000000n);
  Object.assign(req.params[0] as object,{gas:'0x'+(68455).toString(16)});
  return req;
}
