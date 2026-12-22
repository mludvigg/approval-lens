import { describe, expect, it } from 'vitest';
import {
  concatHex,
  encodeAbiParameters,
  encodeFunctionData,
  maxUint256,
  parseAbi,
  parseAbiParameters,
  type Address,
} from 'viem';
import { runCalibrationEvaluation } from '../src/benchmark/calibration';
import { analyzeRequest } from '../src/core/analyzer';
import {
  buildCompactReviewLead,
  buildPlainEnglishSummary,
  formatTokenAmount,
  resolveFocalMeasure,
} from '../src/core/format';
import {
  countSecurityThreatFindings,
  getLocalizedImpactHeadline,
  getLocalizedRequestHeader,
  getMessages,
  localizeActionSummary,
  localizeFinding,
} from '../src/core/i18n';
import { isRecognizedProtocolSpender, lookupKnownContract } from '../src/core/reputation';
import type { InspectionRequest } from '../src/core/types';
import { extractSessionScopesFromRpcMessage } from '../src/inpage/multichainTransport';

const ABI = parseAbi([
  'function approve(address spender, uint256 amount)',
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  'function execute(bytes commands, bytes[] inputs)',
]);

const OWNER = '0x78e4111111111111111111111111111111116346' as Address;
const OTHER_ACCOUNT = '0x8e6d9111111111111111111111111111111e6dce' as Address;
const UNKNOWN_SPENDER = '0x9999999999999999999999999999999999999999' as Address;
const USDC_ARBITRUM = '0xaf88d065e77c8cc2239327c5edb3a432268e5831' as Address;
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address;
const UNISWAP_ROUTER_MAINNET_V2_1_2 = '0x23617e59a5925b2a4bf75d73ff6711cd0b29de85' as Address;
const UNISWAP_ROUTER_ARB_V2_1_2 = '0x2d01411773c8c24805306e89a41f7855c3c4fe65' as Address;
const UNISWAP_V1_2_ARB = '0x5e325eda8064b456f4781070c0738d849c824258' as Address;
const USDC_MAINNET = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as Address;
const WETH_MAINNET = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2' as Address;
const SEAPORT_1_6 = '0x0000000000000068f116a894984e2db1123eb395' as Address;
const MAX_UINT160 = (1n << 160n) - 1n;

describe('Risk Calibration & Alert Fatigue Prevention', () => {
  it('passes all 4-strata calibration fixtures with 0 attack misses', async () => {
    const summary = await runCalibrationEvaluation();
    expect(summary.totalFixtures).toBe(22);
    expect(summary.attackMissCount).toBe(0);
    expect(summary.defiCalibrationPassCount).toBe(5);
    expect(summary.passedCount).toBe(summary.totalFixtures);
  });

  it('scopes verified protocol spender roles strictly by chain ID and contract role', () => {
    const mainnetRouter = isRecognizedProtocolSpender(UNISWAP_ROUTER_MAINNET_V2_1_2, 1);
    expect(mainnetRouter?.role).toBe('dex_router');
    expect(mainnetRouter?.name).toContain('Universal Router v2.1.2 (Ethereum Mainnet)');
    expect(isRecognizedProtocolSpender(UNISWAP_ROUTER_MAINNET_V2_1_2, 42161)).toBeNull();

    const arbRouter = isRecognizedProtocolSpender(UNISWAP_ROUTER_ARB_V2_1_2, 42161);
    expect(arbRouter?.role).toBe('dex_router');
    expect(arbRouter?.name).toContain('Universal Router v2.1.2');

    // Universal Router v1.2 uses separate deployment addresses on Mainnet vs Arbitrum
    expect(isRecognizedProtocolSpender('0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad', 42161)).toBeNull();
    expect(isRecognizedProtocolSpender(UNISWAP_V1_2_ARB, 42161)?.role).toBe('dex_router');

    // Chain-scoped: Arbitrum router v2.1.2 must not match on Mainnet (1)
    expect(isRecognizedProtocolSpender(UNISWAP_ROUTER_ARB_V2_1_2, 1)).toBeNull();

    // Token contracts and NFT marketplaces do not qualify as recognized DeFi spenders
    expect(isRecognizedProtocolSpender(USDC_ARBITRUM, 42161)).toBeNull();
    expect(isRecognizedProtocolSpender(SEAPORT_1_6, 1)).toBeNull();
  });

  it('decodes Ethereum UniversalRouter v2.1.2 ETH->USDC swap commands, declared minimum output, and UNCONFIRMED_PARTIAL exposure', async () => {
    const req: InspectionRequest = {
      requestId: 'calib-mainnet-ur-eth-usdc',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'eth_sendTransaction',
      origin: 'https://app.uniswap.org',
      walletName: 'MetaMask',
      chainIdHex: '0x1',
      account: OWNER,
      payloadHash: 'a'.repeat(64),
      params: [
        {
          from: OWNER,
          to: UNISWAP_ROUTER_MAINNET_V2_1_2,
          value: '0x2386f26fc10000', // 0.01 ETH
          gas: '0x20de7', // 134,631 gas units (no maxFeePerGas)
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'execute',
            args: [
              '0x0b00',
              [
                encodeAbiParameters(parseAbiParameters('address, uint256'), [
                  '0x0000000000000000000000000000000000000002',
                  10_000_000_000_000_000n,
                ]),
                encodeAbiParameters(
                  parseAbiParameters('address, uint256, uint256, bytes, bool'),
                  [
                    '0x0000000000000000000000000000000000000001',
                    10_000_000_000_000_000n,
                    29_500_000n,
                    concatHex([WETH_MAINNET, '0x0001f4', USDC_MAINNET]),
                    false,
                  ],
                ),
              ],
            ],
          }),
        },
      ],
    };

    const res = await analyzeRequest(req, { mainnetPolicy: true });
    expect(res.verdict).toBe('REVIEW_NEEDED');
    expect(res.findings.some((f) => f.severity === 'HIGH' || f.severity === 'CRITICAL')).toBe(false);
    expect(res.assessment?.counterparty.classification).toBe('RECOGNIZED_PROTOCOL_ROLE');
    expect(res.assessment?.counterparty.name).toContain('Universal Router v2.1.2');
    expect(res.assessment?.exposure.classification).toBe('UNCONFIRMED_PARTIAL');
    expect(res.assessment?.confidence.classification).toBe('PARTIAL_DECODE');

    expect(res.decoded.subActions?.length).toBe(2);
    expect(res.decoded.outputTokenAddress?.toLowerCase()).toBe(USDC_MAINNET.toLowerCase());
    expect(res.decoded.minOutputRaw).toBe('29500000');
    expect(res.gasEstimate?.gasLimit).toBe('134631');
    expect(res.gasEstimate?.maxPossibleFeeWei).toBeUndefined();

    expect(buildPlainEnglishSummary(res, 'en')).toContain('declared minimum output of 29.5 USDC');
    expect(buildCompactReviewLead(res, 'en')).toContain('not simulated');
    expect(getLocalizedRequestHeader(res.decoded, 'app.uniswap.org', 'en', 1).title).toBe(
      'Swap ETH for USDC',
    );
    expect(getLocalizedRequestHeader(res.decoded, 'app.uniswap.org', 'pt-BR', 1).title).toBe(
      'Trocar ETH por USDC',
    );
    const v3Focal = resolveFocalMeasure(res, 'en');
    expect(v3Focal.value).toBe('0.01 ETH → min 29.5 USDC');
    expect(v3Focal.primaryValue).toBe('0.01 ETH');
    expect(v3Focal.secondaryValue).toBe('→ min 29.5 USDC');
    expect(getMessages('en').gasLimitLabel).toBe('Gas limit');
    expect(getMessages('en').exposureUnconfirmedPartial).toContain('inner steps unverified');
    expect(
      localizeActionSummary(res.decoded.subActions![1], 'pt-BR', (a) => lookupKnownContract(a, 1)),
    ).toContain('WETH -> USDC');
    expect(formatTokenAmount('29500000', 6, 'USDC')).toBe('29.5 USDC');
  });

  it('catches nested PERMIT2_PERMIT inside UniversalRouter.execute when targeting unknown spender', async () => {
    const req: InspectionRequest = {
      requestId: 'calib-ur-hidden-permit2',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'eth_sendTransaction',
      origin: 'https://app.uniswap.org',
      chainIdHex: '0x1',
      payloadHash: 'f'.repeat(64),
      params: [
        {
          from: OWNER,
          to: UNISWAP_ROUTER_MAINNET_V2_1_2,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'execute',
            args: [
              '0x0a',
              [
                encodeAbiParameters(
                  parseAbiParameters(
                    '((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline), bytes signature',
                  ),
                  [
                    {
                      details: {
                        token: USDC_MAINNET,
                        amount: MAX_UINT160,
                        expiration: 1899936000,
                        nonce: 0,
                      },
                      spender: UNKNOWN_SPENDER,
                      sigDeadline: 1899936000n,
                    },
                    '0x1234',
                  ],
                ),
              ],
            ],
          }),
        },
      ],
    };

    const res = await analyzeRequest(req, {
      mainnetPolicy: true,
      nowMs: Date.parse('2026-12-17T12:00:00.000Z'),
    });
    expect(res.verdict).toBe('HIGH_RISK');
    expect(res.findings.some((f) => f.id === 'PERMIT2_UNLIMITED')).toBe(true);
    expect(res.assessment?.counterparty.classification).toBe('UNVERIFIED_EXTERNAL');
  });

  it('keeps unresolved Arbitrum Uniswap wallet_sendCalls batch while preserving exposure findings & localization', async () => {
    const req: InspectionRequest = {
      requestId: 'calib-uniswap-arb',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'wallet_sendCalls',
      origin: 'https://app.uniswap.org',
      walletName: 'MetaMask',
      chainIdHex: '0xa4b1',
      account: OWNER,
      payloadHash: 'c'.repeat(64),
      params: [
        {
          version: '2.0.0',
          chainId: '0xa4b1',
          from: OWNER,
          calls: [
            {
              to: USDC_ARBITRUM,
              data: encodeFunctionData({ abi: ABI, functionName: 'approve', args: [PERMIT2, maxUint256] }),
            },
            {
              to: PERMIT2,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'approve',
                args: [USDC_ARBITRUM, UNISWAP_ROUTER_ARB_V2_1_2, MAX_UINT160, 1899936000],
              }),
            },
            {
              to: UNISWAP_ROUTER_ARB_V2_1_2,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'execute',
                args: ['0x00', ['0xdeadbeef']],
              }),
            },
          ],
        },
      ],
    };

    const res = await analyzeRequest(req, {
      mainnetPolicy: true,
      nowMs: Date.parse('2026-12-17T12:00:00.000Z'),
    });

    expect(res.verdict).toBe('HIGH_RISK');
    expect(getLocalizedRequestHeader(res.decoded, 'app.uniswap.org', 'en', 42161).title).toBe(
      'Approve USDC & swap',
    );
    expect(buildCompactReviewLead(res, 'en')).toContain('Permit2 allowance');
    expect(buildCompactReviewLead(res, 'en')).toContain('Final output unverified');
    expect(res.assessment?.counterparty.classification).toBe('RECOGNIZED_PROTOCOL_ROLE');
    expect(res.assessment?.exposure.classification).toBe('BROAD_PERSISTENT');
    expect(res.assessment?.exposure.deadline).toBeUndefined();
    expect(res.assessment?.exposure.grants?.[0].deadline).toBeUndefined();
    expect(res.assessment?.exposure.grants?.[1].deadline).toBe('1899936000');
    expect(res.assessment?.confidence.classification).toBe('PARTIAL_DECODE');
    expect(res.assessment?.simulationPerformed).toBe(false);

    // Original exposure findings preserved cleanly without "hidden inside multicall" accusation
    const unlimFindings = res.findings.filter((f) => f.id === 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL');
    expect(unlimFindings.length).toBe(2);
    expect(unlimFindings[0].title.toLowerCase()).not.toContain('hidden');

    // Localized PT-BR nested sub-actions & neutral notice labels
    const subs = res.decoded.subActions ?? [];
    expect(subs.length).toBe(3);
    expect(localizeActionSummary(subs[0], 'pt-BR', (a) => lookupKnownContract(a, 42161))).toContain(
      'até revogar',
    );
    expect(localizeActionSummary(subs[1], 'pt-BR', (a) => lookupKnownContract(a, 42161))).toContain(
      'Permit2 de USDC sem limite',
    );
    expect(localizeActionSummary(subs[2], 'pt-BR', (a) => lookupKnownContract(a, 42161))).toContain(
      'rota interna não decodificada',
    );
    expect(getMessages('pt-BR').verdictLabels.PERMISSION_NOTICE).toBe('AVISO DE PERMISSÃO');
    expect(getLocalizedImpactHeadline(res, 3, 'en')).toContain('High risk');
    expect(localizeFinding(unlimFindings[1], 'pt-BR').title).toContain('Permit2 ILIMITADA');
  });

  it('never calibrates expired Permit2 or official-origin Permit2 to unknown spender', async () => {
    const expiredPermitReq: InspectionRequest = {
      requestId: 'calib-expired-permit2',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'eth_sendTransaction',
      origin: 'https://app.uniswap.org',
      chainIdHex: '0xa4b1',
      payloadHash: 'd'.repeat(64),
      params: [
        {
          from: OWNER,
          to: PERMIT2,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [USDC_ARBITRUM, UNISWAP_ROUTER_ARB_V2_1_2, MAX_UINT160, 1700000000],
          }),
        },
      ],
    };

    const expiredRes = await analyzeRequest(expiredPermitReq, {
      mainnetPolicy: true,
      nowMs: Date.parse('2026-12-17T12:00:00.000Z'),
    });
    expect(expiredRes.verdict).toBe('HIGH_RISK');
    expect(expiredRes.findings.some((f) => f.id === 'PERMISSION_ALREADY_EXPIRED')).toBe(true);

    const poisonedFromUniswap: InspectionRequest = {
      requestId: 'calib-poisoned-uniswap',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'eth_sendTransaction',
      origin: 'https://app.uniswap.org',
      chainIdHex: '0xa4b1',
      payloadHash: 'e'.repeat(64),
      params: [
        {
          from: OWNER,
          to: USDC_ARBITRUM,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [UNKNOWN_SPENDER, maxUint256],
          }),
        },
      ],
    };

    const poisonedRes = await analyzeRequest(poisonedFromUniswap, {
      mainnetPolicy: true,
      nowMs: Date.parse('2026-12-17T12:00:00.000Z'),
    });
    expect(poisonedRes.verdict).toBe('HIGH_RISK');
    expect(poisonedRes.assessment?.counterparty.classification).toBe('UNVERIFIED_EXTERNAL');
  });

  it('flags signer-vs-active-account mismatch and tracks CAIP-25 session scope changes', async () => {
    const mismatchReq: InspectionRequest = {
      requestId: 'calib-signer-mismatch',
      createdAt: '2026-12-17T12:00:00.000Z',
      method: 'eth_sendTransaction',
      origin: 'https://app.uniswap.org',
      chainIdHex: '0xa4b1',
      account: OTHER_ACCOUNT,
      payloadHash: 'f'.repeat(64),
      params: [
        {
          from: OWNER,
          to: USDC_ARBITRUM,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [PERMIT2, 10_000_000n],
          }),
        },
      ],
    };

    const res = await analyzeRequest(mismatchReq, { mainnetPolicy: true });
    expect(res.findings.some((f) => f.id === 'SIGNER_CONTEXT_MISMATCH')).toBe(true);
    expect(res.verdict).toBe('REVIEW_NEEDED');

    const scopeMap = new Map<string, string>();
    extractSessionScopesFromRpcMessage(
      {
        result: {
          sessionScopes: {
            'eip155:42161': { accounts: [`eip155:42161:${OWNER}`] },
          },
        },
      },
      scopeMap,
    );
    expect(scopeMap.get('eip155:42161')).toBe(OWNER.toLowerCase());
  });

  it('communicates qualified clear conclusions for Uniswap ETH-to-USDC without alarmist alert counts across all 3 locales', async () => {
    // 1) Partial V4_SWAP (0x10 unsupported command) + attached native ETH on Universal Router v2.1.2
    const v4SwapData = encodeFunctionData({
      abi: ABI,
      functionName: 'execute',
      args: ['0x10', ['0xdeadbeef']],
    });
    const v4Res = await analyzeRequest(
      {
        requestId: 'risk-comm-ur-v4',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://app.uniswap.org',
        chainIdHex: '0x1',
        payloadHash: 'a'.repeat(64),
        params: [
          {
            from: OWNER,
            to: UNISWAP_ROUTER_MAINNET_V2_1_2,
            value: '0x2386f26fc10000',
            data: v4SwapData,
          },
        ],
      },
      { mainnetPolicy: true },
    );

    expect(v4Res.verdict).toBe('REVIEW_NEEDED');
    expect(countSecurityThreatFindings(v4Res.findings)).toBe(0);

    for (const locale of ['en', 'pt-BR', 'es'] as const) {
      const headline = getLocalizedImpactHeadline(v4Res, 0, locale);
      const lead = buildCompactReviewLead(v4Res, locale);
      expect(headline).not.toMatch(/warnings? detected|alerts? detected|alertas? detectad|Safe/i);
      expect(lead).not.toMatch(/Safe/i);
      const v4Focal = resolveFocalMeasure(v4Res, locale);
      expect(v4Focal.primaryValue).toBe(locale === 'en' ? '0.01 ETH' : '0,01 ETH');
      if (locale === 'en') {
        expect(headline).toBe('No high-risk indicators detected in the analyzed portions');
        expect(lead).toContain('not verified');
        expect(lead).toContain('not simulated');
        expect(v4Focal.secondaryValue).toBe('Output unverified');
      } else if (locale === 'pt-BR') {
        expect(headline).toBe('Nenhum indicador de alto risco nas partes analisadas');
        expect(lead).toContain('não foram verificados');
        expect(lead).toContain('não foi simulado');
        expect(v4Focal.secondaryValue).toBe('Saída não verificada');
      } else {
        expect(headline).toBe('Sin indicadores de alto riesgo en las partes analizadas');
        expect(lead).toContain('no fueron verificados');
        expect(lead).toContain('no fue simulado');
        expect(v4Focal.secondaryValue).toBe('Salida no verificada');
      }
    }

    // 2) Decoded WRAP_ETH + V3_SWAP_EXACT_IN + attached native ETH (no unsupported opcodes, still no EVM simulation)
    const v3Path = concatHex([WETH_MAINNET, '0x0001f4', USDC_MAINNET]);
    const wrapInput = encodeAbiParameters(parseAbiParameters('address, uint256'), [
      '0x0000000000000000000000000000000000000002',
      10000000000000000n,
    ]);
    const swapInput = encodeAbiParameters(parseAbiParameters('address, uint256, uint256, bytes, bool'), [
      '0x0000000000000000000000000000000000000001',
      10000000000000000n,
      29500000n,
      v3Path,
      false,
    ]);
    const v3SwapData = encodeFunctionData({
      abi: ABI,
      functionName: 'execute',
      args: ['0x0b00', [wrapInput, swapInput]],
    });
    const v3Res = await analyzeRequest(
      {
        requestId: 'risk-comm-ur-v3',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://app.uniswap.org',
        chainIdHex: '0x1',
        payloadHash: 'b'.repeat(64),
        params: [
          {
            from: OWNER,
            to: UNISWAP_ROUTER_MAINNET_V2_1_2,
            value: '0x2386f26fc10000',
            data: v3SwapData,
          },
        ],
      },
      { mainnetPolicy: true },
    );

    expect(v3Res.verdict).toBe('REVIEW_NEEDED');
    expect(countSecurityThreatFindings(v3Res.findings)).toBe(0);
    expect(getLocalizedImpactHeadline(v3Res, 0, 'en')).toBe(
      'No high-risk indicators detected in the analyzed portions',
    );
    expect(buildCompactReviewLead(v3Res, 'en')).toContain('Declared swap parameters');
    expect(buildCompactReviewLead(v3Res, 'en')).toContain('not simulated');
  });

  it('never displays reassuring conclusions for unanalyzed, 4byte-guessed, mismatched, or dangerous requests', async () => {
    const unknownRes = await analyzeRequest(
      {
        requestId: 'anti-reassure-unknown',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://unknown.example',
        chainIdHex: '0x1',
        payloadHash: 'c'.repeat(64),
        params: [{ from: OWNER, to: '0x4444444444444444444444444444444444444444', data: '0x12345678abcd' }],
      },
      { mainnetPolicy: true },
    );

    const fourByteMock = {
      ...unknownRes,
      verdict: 'REVIEW_NEEDED' as const,
      decoded: {
        ...unknownRes.decoded,
        kind: 'SOURCIFY_DECODED' as const,
        abiSource: 'fourbyte_unverified' as const,
      },
      findings: [
        {
          id: 'FOURBYTE_UNVERIFIED_GUESS',
          severity: 'MEDIUM' as const,
          title: 'Function guessed via 4byte.directory',
          explanation: 'Selector collided.',
          source: 'fourbyte_guess' as const,
        },
      ],
    };

    const mismatchRes = await analyzeRequest(
      {
        requestId: 'anti-reassure-mismatch',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://app.uniswap.org',
        chainIdHex: '0xa4b1',
        account: OTHER_ACCOUNT,
        payloadHash: 'd'.repeat(64),
        params: [
          {
            from: OWNER,
            to: USDC_ARBITRUM,
            data: encodeFunctionData({
              abi: ABI,
              functionName: 'approve',
              args: [PERMIT2, 10_000_000n],
            }),
          },
        ],
      },
      { mainnetPolicy: true },
    );

    const deployRes = await analyzeRequest(
      {
        requestId: 'anti-reassure-deploy',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://remix.ethereum.org',
        chainIdHex: '0x1',
        payloadHash: 'e'.repeat(64),
        params: [{ from: OWNER, data: '0x6080604052348015600f57600080fd5b50603f80601d6000396000f3fe' }],
      },
      { mainnetPolicy: true },
    );

    const reassuranceRegex = /no high-risk|nenhum indicador de alto risco|sin indicadores de alto riesgo|\bsafe\b/i;
    for (const sample of [unknownRes, fourByteMock, mismatchRes, deployRes]) {
      for (const locale of ['en', 'pt-BR', 'es'] as const) {
        const headline = getLocalizedImpactHeadline(
          sample,
          countSecurityThreatFindings(sample.findings),
          locale,
        );
        expect(headline).not.toMatch(reassuranceRegex);
      }
    }

    // HIGH_RISK and KNOWN_MALICIOUS remain unambiguously dangerous across locales
    const highRiskRes = await analyzeRequest(
      {
        requestId: 'anti-reassure-high-risk',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://evil.example',
        chainIdHex: '0x1',
        payloadHash: 'f'.repeat(64),
        params: [
          {
            from: OWNER,
            to: USDC_MAINNET,
            data: encodeFunctionData({
              abi: ABI,
              functionName: 'approve',
              args: [UNKNOWN_SPENDER, maxUint256],
            }),
          },
        ],
      },
      { mainnetPolicy: true },
    );
    expect(highRiskRes.verdict).toBe('HIGH_RISK');
    expect(
      getLocalizedImpactHeadline(highRiskRes, countSecurityThreatFindings(highRiskRes.findings), 'en'),
    ).toMatch(/High risk detected/i);

    const malRes = await analyzeRequest(
      {
        requestId: 'anti-reassure-malicious',
        createdAt: '2026-12-17T12:00:00.000Z',
        method: 'eth_sendTransaction',
        origin: 'https://evil.example',
        chainIdHex: '0x1',
        payloadHash: 'f'.repeat(64),
        params: [
          {
            from: OWNER,
            to: USDC_MAINNET,
            data: encodeFunctionData({
              abi: ABI,
              functionName: 'approve',
              args: ['0xbad0000000000000000000000000000000000bad', maxUint256],
            }),
          },
        ],
      },
      { mainnetPolicy: true },
    );
    expect(malRes.verdict).toBe('KNOWN_MALICIOUS');
    expect(getLocalizedImpactHeadline(malRes, countSecurityThreatFindings(malRes.findings), 'en')).toMatch(
      /Likely dangerous/i,
    );
  });
});
