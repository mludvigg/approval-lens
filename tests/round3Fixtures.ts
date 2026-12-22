import { encodeFunctionData, maxUint256, parseAbi, type Hex } from 'viem';
import { arbUSDC, owner, request, usdc } from './postHtmlFixtures';

export const relay = '0x4cD00E387622C35bDDB9b4c962C136462338BC31';
const abi = parseAbi([
  'function approve(address,uint256)',
  'function depositErc20(address,address,uint256,bytes32)',
]);
export function depositData(token: Hex = arbUSDC, depositor: Hex = owner) {
  return encodeFunctionData({abi,functionName:'depositErc20',
    args:[depositor,token,1250000n,`0x${'9a'.repeat(32)}`]});
}
export function relayBatch(data:string=depositData(),target:string=relay,chainId='0xa4b1') {
  const token = chainId==='0x1'?usdc:arbUSDC;
  const approval = encodeFunctionData({abi,functionName:'approve',args:[relay,maxUint256]});
  return {...request(token,approval,0n,chainId),method:'wallet_sendCalls' as const,
    params:[{chainId,from:owner,calls:[{to:token,data:approval},{to:target,data}]}]};
}
