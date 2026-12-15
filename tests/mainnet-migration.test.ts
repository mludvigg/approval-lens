import { describe, expect, it } from 'vitest';
import { encodeFunctionData, parseAbi, type Address } from 'viem';
import { analyzeRequest } from '../src/core/analyzer';
import { buildPlainEnglishSummary, formatTokenAmount, resolveFocalMeasure } from '../src/core/format';
import { SUPPORTED_NETWORKS, getNativeCurrencySymbol } from '../src/core/networks';
import type { InspectionRequest } from '../src/core/types';

const USER = '0x1111111111111111111111111111111111111111' as Address;
const OTHER = '0x5555555555555555555555555555555555555555' as Address;
const DRAINER = '0xbad0000000000000000000000000000000000bad' as Address;

function req(overrides: Partial<InspectionRequest>): InspectionRequest {
  return {
    requestId: 'mn-test-001',
    createdAt: '2026-12-15T18:00:00.000Z',
    method: 'eth_sendTransaction',
    params: [],
    payloadHash: '0'.repeat(64),
    origin: 'https://app.uniswap.org',
    walletName: 'MetaMask',
    chainIdHex: '0x1',
    account: USER,
    ...overrides,
  };
}

describe('Mainnet Migration & Sepolia Testing Issue Fixes (v0.6.0-rc.1)', () => {
  it('never formats non-zero micro native transfers (< 0.000001) as "0 ETH" and uses chain-specific native symbols', async () => {
    // Issue #1: 100,000,000,000 wei = 0.0000001 ETH (previously sliced at 6 decimals -> "0 ETH")
    const formattedMicro = formatTokenAmount('100000000000', 18, 'ETH', false);
    expect(formattedMicro).toBe('0.0000001 ETH');

    // Genuine 0 value stays "0 ETH"
    expect(formatTokenAmount('0', 18, 'ETH', false)).toBe('0 ETH');

    // Polygon PoS (0x89 / 137) formats native value as POL
    expect(getNativeCurrencySymbol(137)).toBe('POL');
    const polyRes = await analyzeRequest(
      req({
        chainIdHex: '0x89',
        params: [{ from: USER, to: OTHER, value: '0X174876E800' }],
      }),
      { mainnetPolicy: true },
    );
    expect(polyRes.verdict).toBe('UNDERSTOOD');
    expect(resolveFocalMeasure(polyRes, 'en').value).toBe('0.0000001 POL');
    expect(buildPlainEnglishSummary(polyRes, 'en')).toContain('0.0000001 POL');
  });

  it('distinguishes contract deployment initcode (0x60806040...) from unknown function selectors and skips Sourcify', async () => {
    // Issue #2: missing `to` + Solidity 0x60806040... creation bytecode
    let fetchCalls = 0;
    const initcode =
      '0x6080604052348015600f57600080fd5b50603f80601d6000396000f3fe6080604052600080fdfea26469706673582212';

    const deployRes = await analyzeRequest(
      req({
        params: [{ from: USER, data: initcode, value: '0x0' }],
      }),
      {
        mainnetPolicy: true,
        abiLookupEnabled: true,
        fetchImpl: async () => {
          fetchCalls += 1;
          throw new Error('Should not query Sourcify for CREATE initcode');
        },
      },
    );

    expect(fetchCalls).toBe(0);
    expect(deployRes.decoded.kind).toBe('CONTRACT_DEPLOYMENT');
    expect(deployRes.decoded.selector).toBeUndefined();
    expect(deployRes.decoded.targetContract).toBeUndefined();
    expect(deployRes.decoded.bytecodeBytes).toBeGreaterThan(20);
    expect(deployRes.verdict).toBe('REVIEW_NEEDED');
    expect(deployRes.findings.some((f) => f.id === 'CONTRACT_DEPLOYMENT')).toBe(true);
    expect(deployRes.findings.some((f) => f.id === 'OPAQUE_CALLDATA')).toBe(false);
  });

  it('explicitly flags payloads containing the zero address (0x0000...0000) without ever fabricating one as fallback', async () => {
    // Issue #3: Omitted `to` does not invent 0x0000...0000; explicit `to: 0x0000...0000` DOES trigger ZERO_ADDRESS_INTERACTION
    const zeroTxRes = await analyzeRequest(
      req({
        params: [{ from: USER, to: '0x0000000000000000000000000000000000000000', value: '0xde0b6b3a7640000' }],
      }),
      { mainnetPolicy: true },
    );
    expect(zeroTxRes.verdict).toBe('HIGH_RISK');
    expect(
      zeroTxRes.findings.some(
        (f) => f.id === 'ZERO_ADDRESS_INTERACTION' && f.severity === 'CRITICAL',
      ),
    ).toBe(true);
  });

  it('accurately reports dApp-supplied vs wallet-estimated gas fees and flags excessive fee caps', async () => {
    // Issue #5a: Omitted gas fields -> honest wallet_estimated status
    const omittedGasRes = await analyzeRequest(
      req({
        params: [{ from: USER, to: OTHER, value: '0x1' }],
      }),
      { mainnetPolicy: true },
    );
    expect(omittedGasRes.gasEstimate?.status).toBe('wallet_estimated');

    // Issue #5b: High maxFeePerGas * gas -> excessive gas fee finding even on 0 ETH transfer
    const drainGasRes = await analyzeRequest(
      req({
        params: [
          {
            from: USER,
            to: OTHER,
            value: '0x0',
            gas: '0x5208', // 21,000
            maxFeePerGas: '0x2d79883d2000', // 50,000 gwei -> ~1.05 ETH max fee!
          },
        ],
      }),
      { mainnetPolicy: true },
    );
    expect(drainGasRes.gasEstimate?.status).toBe('dapp_supplied');
    expect(drainGasRes.findings.some((f) => f.id === 'EXCESSIVE_GAS_FEE')).toBe(true);
    expect(drainGasRes.verdict).toBe('HIGH_RISK');
  });

  it('supports Uniswap, Aave v3, Revoke.cash, Base/Arbitrum/OP/Polygon contracts, and catches SIWE spoofing & unlisted chains', async () => {
    expect(SUPPORTED_NETWORKS.map((n) => n.chainId)).toEqual([1, 8453, 42161, 10, 137, 11155111]);

    // 1. Revoke.cash cleanup of a known drainer (`approve(drainer, 0)`) is NOT falsely flagged as KNOWN_MALICIOUS
    const erc20 = parseAbi(['function approve(address,uint256)']);
    const revokeRes = await analyzeRequest(
      req({
        origin: 'https://revoke.cash',
        params: [
          {
            from: USER,
            to: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
            data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [DRAINER, 0n] }),
          },
        ],
      }),
      { mainnetPolicy: true },
    );
    expect(revokeRes.verdict).toBe('UNDERSTOOD');
    expect(revokeRes.findings.some((f) => f.id === 'REVOKING_FLAGGED_SPENDER')).toBe(true);
    expect(revokeRes.findings.some((f) => f.id === 'KNOWN_MALICIOUS_ADDRESS')).toBe(false);

    // 2. Aave v3 supply on Base (8453) with Base USDC (0x8335...2913)
    const aaveAbi = parseAbi([
      'function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)',
    ]);
    const aaveSupplyRes = await analyzeRequest(
      req({
        origin: 'https://app.aave.com',
        chainIdHex: '0x2105', // Base
        params: [
          {
            from: USER,
            to: '0xa238dd80c259a72e81d7e4664a9801593f98d1c5',
            data: encodeFunctionData({
              abi: aaveAbi,
              functionName: 'supply',
              args: ['0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', 250_000_000n, USER, 0],
            }),
          },
        ],
      }),
      { mainnetPolicy: true },
    );
    expect(aaveSupplyRes.verdict).toBe('UNDERSTOOD');
    expect(aaveSupplyRes.decoded.kind).toBe('PROTOCOL_CALL');
    expect(aaveSupplyRes.onChain.tokenSymbol).toBe('USDC');
    expect(aaveSupplyRes.headline).toContain('250 USDC');

    // 3. Aave v3 withdraw routed to a DIFFERENT recipient triggers THIRD_PARTY_RECIPIENT HIGH warning
    const aaveHijackRes = await analyzeRequest(
      req({
        origin: 'https://app.aave.com',
        chainIdHex: '0x1',
        params: [
          {
            from: USER,
            to: '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2',
            data: encodeFunctionData({
              abi: parseAbi(['function withdraw(address asset, uint256 amount, address to)']),
              functionName: 'withdraw',
              args: ['0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', 500_000_000n, OTHER],
            }),
          },
        ],
      }),
      { mainnetPolicy: true },
    );
    expect(aaveHijackRes.verdict).toBe('HIGH_RISK');
    expect(aaveHijackRes.findings.some((f) => f.id === 'THIRD_PARTY_RECIPIENT')).toBe(true);

    // 4. Canonical Across Bridge v3 deposit on Mainnet to self
    const acrossAbi = parseAbi([
      'function depositV3(address depositor, address recipient, address inputToken, address outputToken, uint256 inputAmount, uint256 outputAmount, uint256 destinationChainId, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message)',
    ]);
    const acrossRes = await analyzeRequest(
      req({
        origin: 'https://app.across.to',
        chainIdHex: '0x1',
        params: [
          {
            from: USER,
            to: '0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5',
            data: encodeFunctionData({
              abi: acrossAbi,
              functionName: 'depositV3',
              args: [
                USER,
                USER,
                '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
                '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
                100_000_000n,
                99_500_000n,
                8453n,
                '0x0000000000000000000000000000000000000000',
                1700000000,
                1900000000,
                0,
                '0x',
              ],
            }),
          },
        ],
      }),
      { mainnetPolicy: true },
    );
    expect(acrossRes.verdict).toBe('UNDERSTOOD');
    expect(acrossRes.decoded.protocolName).toBe('Across Protocol v3');

    // 5. SIWE login spoofing (phishing site claiming app.uniswap.org)
    const siweText = `app.uniswap.org wants you to sign in with your Ethereum account:\n${USER}\n\nNonce: 123456`;
    const siweHex =
      '0x' +
      Array.from(new TextEncoder().encode(siweText), (b) => b.toString(16).padStart(2, '0')).join('');
    const spoofSiweRes = await analyzeRequest(
      req({
        origin: 'https://phish-portal.example',
        method: 'personal_sign',
        params: [siweHex, USER],
      }),
      { mainnetPolicy: true },
    );
    expect(spoofSiweRes.verdict).toBe('HIGH_RISK');
    expect(spoofSiweRes.findings.some((f) => f.id === 'SIWE_DOMAIN_MISMATCH')).toBe(true);

    // 6. Unlisted custom EVM chain discloses UNVERIFIED_NETWORK honestly
    const unlistedRes = await analyzeRequest(
      req({
        chainIdHex: '0x1869f', // Chain 99999
        params: [{ from: USER, to: OTHER, value: '0x1' }],
      }),
      { mainnetPolicy: true },
    );
    expect(unlistedRes.verdict).toBe('REVIEW_NEEDED');
    expect(unlistedRes.findings.some((f) => f.id === 'UNVERIFIED_NETWORK')).toBe(true);
  });
});
