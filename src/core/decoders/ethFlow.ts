import { decodeFunctionData, encodeFunctionData, parseAbi, type Hex } from 'viem';
import type { DecodedAction } from '../types';

// Ethereum production deployment and EthFlowOrder.Data, see docs/POST_HTML_QA_2026-12-21.md.
import { lookupKnownContract } from '../reputation';
const abi = parseAbi(['function createOrder((address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,bytes32 appData,uint256 feeAmount,uint32 validTo,bool partiallyFillable,int64 quoteId) order) payable returns (bytes32)']);

export function ethFlow(data: Hex, target?: string, chain?: number, owner?: string): DecodedAction | undefined {
  if (chain !== 1 || lookupKnownContract(target,chain)?.role !== 'eth_flow' || data.length !== 10 + 9 * 64) return;
  const { args } = decodeFunctionData({ abi, data });
  if (encodeFunctionData({ abi, functionName: 'createOrder', args }) !== data.toLowerCase()) return;
  const [order] = args;
  const { buyToken, receiver, sellAmount, feeAmount, buyAmount, validTo, partiallyFillable, quoteId } = order;
  return {
    kind: 'PROTOCOL_CALL', functionName: 'CoWSwapEthFlow.createOrder', protocolName: 'CoW Swap ETH Flow',
    selector: '0x322bba21', targetContract: target, owner, recipient: receiver,
    inputIsNative: true, amountRaw: String(sellAmount), outputTokenAddress: buyToken,
    minOutputRaw: String(buyAmount), deadline: String(validTo), abiSource: 'local', isPartialDecode: true,
    orderDetails: { sellAmountRaw: String(sellAmount), feeAmountRaw: String(feeAmount),
      buyAmountRaw: String(buyAmount), partiallyFillable, quoteId: String(quoteId) },
    decodedArgs: abi[0].inputs[0].components.map(({ name, type }) => ({ name, type, value: String(order[name]) })),
    summary: 'CoW Swap ETH Flow · createOrder(tuple)',
  };
}
