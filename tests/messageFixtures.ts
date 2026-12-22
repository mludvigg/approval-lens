import { stringToHex } from 'viem';
import type { InspectionRequest } from '../src/core/types';
import { request, other } from './postHtmlFixtures';

export const signers = ['0x' + 'ab'.repeat(20), '0x' + 'CaFe129B'.repeat(5)];
export const formats = ['text', 'hex', 'typed'] as const;

export function signRequest(format: typeof formats[number], account = signers[0],
  text = 'Confirm account ' + account.slice(2).toUpperCase()): InspectionRequest {
  const typed = {
    domain: { name: 'Synthetic', chainId: 1 },
    types: {
      EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }],
      Note: [{ name: 'text', type: 'string' }],
    },
    primaryType: 'Note',
    message: { text },
  };
  return {
    ...request(other, '0x'), account,
    method: format === 'typed' ? 'eth_signTypedData_v4' : 'personal_sign',
    params: format === 'typed' ? [account, JSON.stringify(typed)] :
      [format === 'hex' ? stringToHex(text) : text, account],
  };
}

export function opaqueRequest(account: string, batch: boolean): InspectionRequest {
  const data = `0x49290c1c${'0'.repeat(24)}${account.slice(2)}` as const;
  const req = request(other, data, 682499586204124n);
  req.account = account;
  const call = { ...req.params[0] as object, from: account };
  if (!batch) return { ...req, params: [call] };
  return { ...req, method: 'wallet_sendCalls', params: [{ from: account, chainId: '0x1', calls: [call] }] };
}
