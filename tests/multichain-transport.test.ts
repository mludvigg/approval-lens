import { describe, expect, it } from 'vitest';
import { encodeFunctionData, parseAbi } from 'viem';
import { analyzeRequest } from '../src/core/analyzer';
import {
  buildApprovedRpcPayload,
  extractInterceptableRpc,
  extractSessionScopesFromRpcMessage,
  parseCaip2Eip155ChainIdHex,
  resolveSessionAccount,
} from '../src/inpage/multichainTransport';

const USER = '0x1111111111111111111111111111111111111111';
const ARB_USDC = '0xaf88d065e77c8cc2239327c5edb3a432268e5831';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const UNIV_ROUTER = '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad';

describe('CAIP-348 / MetaMask Multichain Transport Extraction', () => {
  it('extracts wallet_sendCalls inside CAIP-27 wallet_invokeMethod with Arbitrum scope eip155:42161', () => {
    const rpc = {
      id: 7,
      jsonrpc: '2.0',
      method: 'wallet_invokeMethod',
      params: {
        scope: 'eip155:42161',
        request: {
          method: 'wallet_sendCalls',
          params: [
            {
              version: '2.0.0',
              atomicRequired: true,
              chainId: '0xa4b1',
              from: USER,
              calls: [
                {
                  to: ARB_USDC,
                  data: encodeFunctionData({
                    abi: parseAbi(['function approve(address,uint256)']),
                    functionName: 'approve',
                    args: [PERMIT2, 402_400n],
                  }),
                },
                {
                  to: PERMIT2,
                  data: '0x00000000',
                },
                {
                  to: UNIV_ROUTER,
                  value: '0x0',
                  data: '0x3593564c',
                },
              ],
            },
          ],
        },
      },
    };

    const extracted = extractInterceptableRpc(rpc);
    expect(extracted.kind).toBe('INTERCEPT');
    if (extracted.kind !== 'INTERCEPT') throw new Error('expected INTERCEPT');

    expect(extracted.isInvokeMethod).toBe(true);
    expect(extracted.rpcId).toBe(7);
    expect(extracted.method).toBe('wallet_sendCalls');
    expect(extracted.scope).toBe('eip155:42161');
    expect(extracted.explicitChainIdHex).toBe('0xa4b1');
    expect(extracted.explicitAccount).toBe(USER);

    const rebuilt = buildApprovedRpcPayload(rpc, extracted, extracted.normalizedParams);
    expect(rebuilt).toEqual(rpc);
  });

  it('passes through non-signing wallet_invokeMethod calls and blocks smuggled batch arrays', () => {
    const benign = extractInterceptableRpc({
      id: 1,
      jsonrpc: '2.0',
      method: 'wallet_invokeMethod',
      params: {
        scope: 'eip155:42161',
        request: { method: 'wallet_getCapabilities', params: [USER] },
      },
    });
    expect(benign.kind).toBe('PASSTHROUGH');

    const batchSmuggle = extractInterceptableRpc({
      id: 2,
      jsonrpc: '2.0',
      method: 'wallet_invokeMethod',
      params: {
        scope: 'eip155:42161',
        request: [
          { method: 'eth_chainId' },
          { method: 'eth_sendTransaction', params: [{ to: UNIV_ROUTER, value: '0x1' }] },
        ],
      },
    });
    expect(batchSmuggle.kind).toBe('BATCH_BLOCK');

    expect(parseCaip2Eip155ChainIdHex('eip155:42161')).toBe('0xa4b1');
    expect(parseCaip2Eip155ChainIdHex('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp')).toBeUndefined();
  });

  it('tracks CAIP-25 sessionScopes from wallet_getSession and wallet_sessionChanged', () => {
    const scopes = new Map<string, string>();
    const updated = extractSessionScopesFromRpcMessage(
      {
        id: 1,
        jsonrpc: '2.0',
        result: {
          sessionScopes: {
            'eip155:42161': {
              accounts: [`eip155:42161:${USER}`],
            },
          },
        },
      },
      scopes,
    );
    expect(updated).toBe(true);
    expect(resolveSessionAccount(scopes, 'eip155:42161', '0xa4b1')).toBe(USER);

    // Cleared on empty sessionScopes notification
    extractSessionScopesFromRpcMessage(
      {
        method: 'wallet_sessionChanged',
        params: { sessionScopes: {} },
      },
      scopes,
    );
    expect(resolveSessionAccount(scopes, 'eip155:42161', '0xa4b1')).toBeUndefined();
  });

  it('analyzes a 3-call Arbitrum Uniswap wallet_sendCalls batch with Arbitrum USDC context', async () => {
    const approveData = encodeFunctionData({
      abi: parseAbi(['function approve(address,uint256)']),
      functionName: 'approve',
      args: [PERMIT2, 402_400n],
    });
    const res = await analyzeRequest(
      {
        requestId: 'arb-uniswap-batch-1',
        createdAt: '2026-12-15T21:40:00.000Z',
        origin: 'https://app.uniswap.org',
        chainIdHex: '0xa4b1',
        account: USER,
        method: 'wallet_sendCalls',
        payloadHash: '0'.repeat(64),
        params: [
          {
            version: '2.0.0',
            atomicRequired: true,
            chainId: '0xa4b1',
            from: USER,
            calls: [
              { to: ARB_USDC, data: approveData, value: '0x0' },
              { to: PERMIT2, data: '0x00000000', value: '0x0' },
              { to: UNIV_ROUTER, data: '0x3593564c', value: '0x0' },
            ],
          },
        ],
      },
      { mainnetPolicy: true },
    );

    expect(res.decoded.kind).toBe('MULTICALL');
    expect(res.decoded.subActions).toHaveLength(3);
    expect(res.decoded.subActions?.[0]?.kind).toBe('ERC20_APPROVE');
    expect(res.decoded.subActions?.[0]?.amountRaw).toBe('402400');
    expect(res.onChain.chainId).toBe(42161);
  });
});
