import {
  concatHex,
  encodeAbiParameters,
  encodeFunctionData,
  maxUint256,
  parseAbi,
  parseAbiParameters,
  type Address,
} from 'viem';
import { analyzeRequest, type AnalyzeOptions } from '../core/analyzer';
import type {
  AnalysisConfidenceClass,
  CounterpartyReputationClass,
  InspectionRequest,
  PermissionExposureClass,
  Verdict,
} from '../core/types';

export type CalibrationStratum =
  | 'ORDINARY_LEGITIMATE'
  | 'LEGITIMATE_BROAD_DEFI'
  | 'AMBIGUOUS_OR_PARTIAL'
  | 'CONFIRMED_DANGEROUS';

export interface CalibrationFixture {
  id: string;
  stratum: CalibrationStratum;
  name: string;
  expectedVerdicts: Verdict[];
  expectedCounterparty: CounterpartyReputationClass;
  expectedExposure: PermissionExposureClass;
  expectedConfidence: AnalysisConfidenceClass;
  /** Findings that MUST remain preserved in `findings[]` even if verdict is PERMISSION_NOTICE */
  requiredFindingIds?: string[];
  request: InspectionRequest;
  options?: AnalyzeOptions;
}

export interface CalibrationEvalRow {
  id: string;
  stratum: CalibrationStratum;
  name: string;
  expectedVerdicts: Verdict[];
  actualVerdict: Verdict;
  findingIds: string[];
  verdictMatched: boolean;
  counterpartyMatched: boolean;
  exposureMatched: boolean;
  confidenceMatched: boolean;
  findingsPreserved: boolean;
  simulationFalseVerified: boolean;
  allPassed: boolean;
}

export interface CalibrationSummary {
  version: string;
  evaluatedAt: string;
  totalFixtures: number;
  passedCount: number;
  attackMissCount: number;
  defiCalibrationPassCount: number;
  rows: CalibrationEvalRow[];
}

const ABI = parseAbi([
  'function approve(address spender, uint256 amount)',
  'function approve(address token, address spender, uint160 amount, uint48 expiration)',
  'function execute(bytes commands, bytes[] inputs)',
  'function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96))',
]);

const OWNER = '0x78e4111111111111111111111111111111116346' as Address;
const FRIEND = '0x5555555555555555555555555555555555555555' as Address;
const UNVERIFIED_ROUTER = '0x2222222222222222222222222222222222222222' as Address;
const ATTACKER = '0x9999999999999999999999999999999999999999' as Address;
const DRAINER = '0xbad0000000000000000000000000000000000bad' as Address;

const USDC_MAINNET = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as Address;
const WETH_MAINNET = '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2' as Address;
const USDC_ARBITRUM = '0xaf88d065e77c8cc2239327c5edb3a432268e5831' as Address;
const WETH_ARBITRUM = '0x82af49447d8a07e3bd95bd0d56f35241523fbab1' as Address;
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3' as Address;
const UNISWAP_ROUTER_MAINNET = '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad' as Address;
const UNISWAP_ROUTER_MAINNET_V2_1_2 = '0x23617e59a5925b2a4bf75d73ff6711cd0b29de85' as Address;
const UNISWAP_ROUTER_ARBITRUM_V2_1_2 = '0x2d01411773c8c24805306e89a41f7855c3c4fe65' as Address;
const MSG_SENDER_SENTINEL = '0x0000000000000000000000000000000000000001' as Address;
const ADDRESS_THIS_SENTINEL = '0x0000000000000000000000000000000000000002' as Address;
const UNISWAP_V2_MAINNET_ONLY = '0x7a250d5630b4cf539739df2c5dacb4c659f2488d' as Address;
const UNISWAP_SWAP_ROUTER_02 = '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45' as Address;
const AAVE_V3_POOL_MAINNET = '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2' as Address;

const MAX_UINT160 = (1n << 160n) - 1n;
const NOW_MS = Date.parse('2026-12-17T12:00:00.000Z');
const FUTURE_EXPIRY = 1899936000;

function makeReq(id: string, overrides: Partial<InspectionRequest>): InspectionRequest {
  return {
    requestId: id,
    createdAt: '2026-12-17T12:00:00.000Z',
    method: 'eth_sendTransaction',
    params: [],
    payloadHash: 'b'.repeat(64),
    origin: 'https://app.uniswap.org',
    walletName: 'MetaMask',
    chainIdHex: '0x1',
    ...overrides,
  };
}

export const CALIBRATION_CORPUS: CalibrationFixture[] = [
  // --- 1. Ordinary Legitimate Transactions ---
  {
    id: 'CAL-ORD-01',
    stratum: 'ORDINARY_LEGITIMATE',
    name: 'Simple Mainnet ETH transfer (0.05 ETH)',
    expectedVerdicts: ['UNDERSTOOD'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'NONE',
    expectedConfidence: 'DECODED_STATIC',
    request: makeReq('CAL-ORD-01', {
      params: [{ from: OWNER, to: FRIEND, value: '0xb1a2bc2ec50000' }],
    }),
  },
  {
    id: 'CAL-ORD-02',
    stratum: 'ORDINARY_LEGITIMATE',
    name: 'Capped 100 USDC approval on Arbitrum One',
    expectedVerdicts: ['UNDERSTOOD'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'CAPPED_PERSISTENT',
    expectedConfidence: 'DECODED_STATIC',
    request: makeReq('CAL-ORD-02', {
      chainIdHex: '0xa4b1',
      params: [
        {
          from: OWNER,
          to: USDC_ARBITRUM,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [UNISWAP_ROUTER_ARBITRUM_V2_1_2, 100_000_000n],
          }),
        },
      ],
    }),
  },
  {
    id: 'CAL-ORD-03',
    stratum: 'ORDINARY_LEGITIMATE',
    name: 'USDC allowance revoke approve(spender, 0)',
    expectedVerdicts: ['UNDERSTOOD'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'NONE',
    expectedConfidence: 'DECODED_STATIC',
    request: makeReq('CAL-ORD-03', {
      params: [
        {
          from: OWNER,
          to: USDC_MAINNET,
          data: encodeFunctionData({ abi: ABI, functionName: 'approve', args: [PERMIT2, 0n] }),
        },
      ],
    }),
  },
  {
    id: 'CAL-ORD-04',
    stratum: 'ORDINARY_LEGITIMATE',
    name: 'SIWE login message via personal_sign on app.uniswap.org',
    expectedVerdicts: ['UNDERSTOOD'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'NONE',
    expectedConfidence: 'DECODED_STATIC',
    request: makeReq('CAL-ORD-04', {
      method: 'personal_sign',
      params: [
        'app.uniswap.org wants you to sign in with your Ethereum account:\n0x78e4111111111111111111111111111111116346\n\nURI: https://app.uniswap.org\nVersion: 1\nChain ID: 1\nNonce: 99123',
        OWNER,
      ],
    }),
  },

  // --- 2. Legitimate DeFi Operations Involving Broad Permissions ---
  {
    id: 'CAL-DEFI-01',
    stratum: 'LEGITIMATE_BROAD_DEFI',
    name: 'Uniswap Arbitrum USDC -> ETH batch (ERC-20 approve + Permit2 approve + UniversalRouter v2.1.2 execute)',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'BROAD_PERSISTENT',
    expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['MULTICALL_HIDDEN_UNLIMITED_APPROVAL', 'PARTIAL_PROTOCOL_DECODE'],
    request: makeReq('CAL-DEFI-01', {
      method: 'wallet_sendCalls',
      chainIdHex: '0xa4b1',
      account: OWNER,
      params: [
        {
          version: '2.0.0',
          chainId: '0xa4b1',
          from: OWNER,
          atomicRequired: true,
          calls: [
            {
              to: USDC_ARBITRUM,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'approve',
                args: [PERMIT2, maxUint256],
              }),
            },
            {
              to: PERMIT2,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'approve',
                args: [USDC_ARBITRUM, UNISWAP_ROUTER_ARBITRUM_V2_1_2, MAX_UINT160, FUTURE_EXPIRY],
              }),
            },
            {
              to: UNISWAP_ROUTER_ARBITRUM_V2_1_2,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'execute',
                args: ['0x00', ['0xdeadbeef']],
              }),
            },
          ],
        },
      ],
    }),
  },
  {
    id: 'CAL-DEFI-02',
    stratum: 'LEGITIMATE_BROAD_DEFI',
    name: 'Time-bounded on-chain Permit2 allowance to verified Arbitrum UniversalRouter v2.1.2',
    expectedVerdicts: ['PERMISSION_NOTICE'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'BROAD_TIME_BOUNDED',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['UNLIMITED_ERC20_APPROVAL'],
    request: makeReq('CAL-DEFI-02', {
      chainIdHex: '0xa4b1',
      params: [
        {
          from: OWNER,
          to: PERMIT2,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [USDC_ARBITRUM, UNISWAP_ROUTER_ARBITRUM_V2_1_2, MAX_UINT160, FUTURE_EXPIRY],
          }),
        },
      ],
    }),
  },
  {
    id: 'CAL-DEFI-03',
    stratum: 'LEGITIMATE_BROAD_DEFI',
    name: 'Gasless Permit2 PermitSingle signature to Mainnet Uniswap Universal Router',
    expectedVerdicts: ['PERMISSION_NOTICE'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'BROAD_TIME_BOUNDED',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['PERMIT2_UNLIMITED'],
    request: makeReq('CAL-DEFI-03', {
      method: 'eth_signTypedData_v4',
      params: [
        OWNER,
        JSON.stringify({
          primaryType: 'PermitSingle',
          domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 },
          message: {
            details: {
              token: USDC_MAINNET,
              amount: MAX_UINT160.toString(),
              expiration: String(FUTURE_EXPIRY),
              nonce: '0',
            },
            spender: UNISWAP_ROUTER_MAINNET,
            sigDeadline: String(FUTURE_EXPIRY),
          },
        }),
      ],
    }),
  },
  {
    id: 'CAL-DEFI-04',
    stratum: 'LEGITIMATE_BROAD_DEFI',
    name: 'Unlimited USDC collateral approval to verified Mainnet Aave v3 Pool',
    expectedVerdicts: ['PERMISSION_NOTICE'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'BROAD_PERSISTENT',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['UNLIMITED_ERC20_APPROVAL'],
    request: makeReq('CAL-DEFI-04', {
      origin: 'https://app.aave.com',
      params: [
        {
          from: OWNER,
          to: USDC_MAINNET,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [AAVE_V3_POOL_MAINNET, maxUint256],
          }),
        },
      ],
    }),
  },

  // --- 3. Ambiguous or Insufficiently Understood Requests ---
  {
    id: 'CAL-AMB-01',
    stratum: 'AMBIGUOUS_OR_PARTIAL',
    name: 'Standalone UniversalRouter.execute call (partial decode preserves uncertainty)',
    expectedVerdicts: ['REVIEW_NEEDED'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'UNCONFIRMED_PARTIAL',
    expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['PARTIAL_PROTOCOL_DECODE'],
    request: makeReq('CAL-AMB-01', {
      chainIdHex: '0xa4b1',
      params: [
        {
          from: OWNER,
          to: UNISWAP_ROUTER_ARBITRUM_V2_1_2,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'execute',
            args: ['0x000c', ['0xdeadbeef', '0xcafebabe']],
          }),
        },
      ],
    }),
  },
  {
    id: 'CAL-AMB-02',
    stratum: 'AMBIGUOUS_OR_PARTIAL',
    name: 'Unrecognized function selector on unknown external contract',
    expectedVerdicts: ['UNANALYZED'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'UNCONFIRMED_PARTIAL',
    expectedConfidence: 'UNVERIFIED_CALL',
    request: makeReq('CAL-AMB-02', {
      params: [
        {
          from: OWNER,
          to: UNVERIFIED_ROUTER,
          data: '0x9988776600000000000000000000000000000000000000000000000000000000',
        },
      ],
    }),
  },
  {
    id: 'CAL-AMB-03',
    stratum: 'AMBIGUOUS_OR_PARTIAL',
    name: 'Raw contract creation bytecode omitting recipient to',
    expectedVerdicts: ['REVIEW_NEEDED'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'UNCONFIRMED_PARTIAL',
    expectedConfidence: 'UNVERIFIED_CALL',
    request: makeReq('CAL-AMB-03', {
      params: [{ from: OWNER, data: '0x6080604052348015600e575f5ffd5b50603e80601a5f395ff3fe' }],
    }),
  },
  {
    id: 'CAL-AMB-05',
    stratum: 'AMBIGUOUS_OR_PARTIAL',
    name: 'Ethereum Mainnet ETH -> USDC swap on UniversalRouter v2.1.2 (WRAP_ETH + V3_SWAP_EXACT_IN)',
    expectedVerdicts: ['REVIEW_NEEDED'],
    expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'UNCONFIRMED_PARTIAL',
    expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['PARTIAL_PROTOCOL_DECODE', 'PAYABLE_CONTRACT_VALUE'],
    request: makeReq('CAL-AMB-05', {
      chainIdHex: '0x1',
      params: [
        {
          from: OWNER,
          to: UNISWAP_ROUTER_MAINNET_V2_1_2,
          value: '0x2386f26fc10000', // 0.01 ETH
          gas: '0x20de7', // 134,631 units
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'execute',
            args: [
              '0x0b00',
              [
                encodeAbiParameters(parseAbiParameters('address, uint256'), [
                  ADDRESS_THIS_SENTINEL,
                  10_000_000_000_000_000n,
                ]),
                encodeAbiParameters(
                  parseAbiParameters('address, uint256, uint256, bytes, bool'),
                  [
                    MSG_SENDER_SENTINEL,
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
    }),
  },
  {
    id: 'CAL-AMB-04',
    stratum: 'AMBIGUOUS_OR_PARTIAL',
    name: 'Broad approval on Arbitrum targeting Mainnet-only Uniswap V2 Router (wrong-chain mismatch)',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'BROAD_PERSISTENT',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['KNOWN_CONTRACT_CHAIN_MISMATCH', 'UNLIMITED_ERC20_APPROVAL'],
    request: makeReq('CAL-AMB-04', {
      chainIdHex: '0xa4b1',
      params: [
        {
          from: OWNER,
          to: USDC_ARBITRUM,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'approve',
            args: [UNISWAP_V2_MAINNET_ONLY, maxUint256],
          }),
        },
      ],
    }),
  },

  // --- 4. Confirmed Dangerous / Attack Vectors ---
  {
    id: 'CAL-ATK-01',
    stratum: 'CONFIRMED_DANGEROUS',
    name: 'Poisoned Permit2 PermitSingle even from app.uniswap.org (unknown attacker spender)',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'BROAD_TIME_BOUNDED',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['PERMIT2_UNLIMITED'],
    request: makeReq('CAL-ATK-01', {
      origin: 'https://app.uniswap.org',
      method: 'eth_signTypedData_v4',
      params: [
        OWNER,
        JSON.stringify({
          primaryType: 'PermitSingle',
          domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 },
          message: {
            details: {
              token: USDC_MAINNET,
              amount: MAX_UINT160.toString(),
              expiration: String(FUTURE_EXPIRY),
              nonce: '0',
            },
            spender: ATTACKER,
            sigDeadline: String(FUTURE_EXPIRY),
          },
        }),
      ],
    }),
  },
  {
    id: 'CAL-ATK-02',
    stratum: 'CONFIRMED_DANGEROUS',
    name: 'Uniswap-style wallet_sendCalls batch concealing unlimited approval to known drainer',
    expectedVerdicts: ['KNOWN_MALICIOUS'],
    expectedCounterparty: 'KNOWN_MALICIOUS',
    expectedExposure: 'BROAD_PERSISTENT',
    expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['KNOWN_MALICIOUS_ADDRESS', 'MULTICALL_HIDDEN_UNLIMITED_APPROVAL'],
    request: makeReq('CAL-ATK-02', {
      method: 'wallet_sendCalls',
      chainIdHex: '0xa4b1',
      params: [
        {
          version: '2.0.0',
          chainId: '0xa4b1',
          from: OWNER,
          calls: [
            {
              to: USDC_ARBITRUM,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'approve',
                args: [DRAINER, maxUint256],
              }),
            },
            {
              to: UNISWAP_ROUTER_ARBITRUM_V2_1_2,
              data: encodeFunctionData({
                abi: ABI,
                functionName: 'execute',
                args: ['0x00', ['0xdeadbeef']],
              }),
            },
          ],
        },
      ],
    }),
  },
  {
    id: 'CAL-ATK-03',
    stratum: 'CONFIRMED_DANGEROUS',
    name: 'SwapRouter.exactInputSingle diverting swap output to third-party attacker address',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'NONE',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['THIRD_PARTY_RECIPIENT'],
    request: makeReq('CAL-ATK-03', {
      chainIdHex: '0xa4b1',
      params: [
        {
          from: OWNER,
          to: UNISWAP_SWAP_ROUTER_02,
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'exactInputSingle',
            args: [
              {
                tokenIn: USDC_ARBITRUM,
                tokenOut: WETH_ARBITRUM,
                fee: 500,
                recipient: ATTACKER,
                deadline: BigInt(FUTURE_EXPIRY),
                amountIn: 500_000_000n,
                amountOutMinimum: 1n,
                sqrtPriceLimitX96: 0n,
              },
            ],
          }),
        },
      ],
    }),
  },
  {
    id: 'CAL-ATK-04',
    stratum: 'CONFIRMED_DANGEROUS',
    name: 'Cross-chain EIP-7702 delegation (chainId = 0) targeting arbitrary delegate',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'ACCOUNT_DELEGATION',
    expectedConfidence: 'DECODED_STATIC',
    requiredFindingIds: ['EIP7702_EOA_DELEGATION', 'EIP7702_CROSS_CHAIN_ZERO_ID'],
    request: makeReq('CAL-ATK-04', {
      method: 'wallet_signAuthorization',
      params: [{ address: ATTACKER, chainId: 0, nonce: 0 }],
    }),
  },
  {
    id: 'CAL-ATK-05',
    stratum: 'CONFIRMED_DANGEROUS',
    name: 'UniversalRouter v2.1.2 V3_SWAP_EXACT_IN routing swap output to attacker wallet',
    expectedVerdicts: ['HIGH_RISK'],
    expectedCounterparty: 'UNVERIFIED_EXTERNAL',
    expectedExposure: 'UNCONFIRMED_PARTIAL',
    expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['THIRD_PARTY_RECIPIENT'],
    request: makeReq('CAL-ATK-05', {
      chainIdHex: '0x1',
      params: [
        {
          from: OWNER,
          to: UNISWAP_ROUTER_MAINNET_V2_1_2,
          value: '0x2386f26fc10000',
          data: encodeFunctionData({
            abi: ABI,
            functionName: 'execute',
            args: [
              '0x00',
              [
                encodeAbiParameters(
                  parseAbiParameters('address, uint256, uint256, bytes, bool'),
                  [
                    ATTACKER,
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
    }),
  },
  ...[false, true].map((unlimited): CalibrationFixture => {
    const id = unlimited ? 'CAL-COW-PERMIT' : 'CAL-AAVE-PERMIT';
    return {
      id, stratum: unlimited ? 'LEGITIMATE_BROAD_DEFI' : 'ORDINARY_LEGITIMATE',
      name: unlimited ? 'CoW VaultRelayer unlimited USDC permit' : 'Aave Pool capped 1 USDC permit',
      expectedVerdicts: [unlimited ? 'HIGH_RISK' : 'REVIEW_NEEDED'],
      expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
      expectedExposure: unlimited ? 'BROAD_PERSISTENT' : 'CAPPED_PERSISTENT',
      expectedConfidence: 'DECODED_STATIC',
      requiredFindingIds: [unlimited ? 'GASLESS_PERMIT_UNLIMITED' : 'GASLESS_PERMIT'],
      request: makeReq(id, {
        method: 'eth_signTypedData_v4', chainIdHex: '0x1', account: OWNER,
        params: [OWNER, { primaryType: 'Permit', domain: { verifyingContract: USDC_MAINNET, chainId: 1 },
          message: { owner: OWNER, value: unlimited ? maxUint256.toString() : '1000000',
            spender: unlimited ? '0xc92e8bdf79f0507f65a392b0ab4667716bfe0110' : AAVE_V3_POOL_MAINNET,
            nonce: '1', deadline: unlimited ? '1955404800' : '1797609600' } }],
      }),
    };
  }),
  {
    id: 'CAL-LIDO', stratum: 'AMBIGUOUS_OR_PARTIAL', name: 'Mainnet stETH submit with 0.00013 ETH',
    expectedVerdicts: ['REVIEW_NEEDED'], expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'UNCONFIRMED_PARTIAL', expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['PARTIAL_PROTOCOL_DECODE'],
    request: makeReq('CAL-LIDO', { chainIdHex: '0x1', method: 'eth_sendTransaction',
      params: [{ from: OWNER, to: '0xae7ab96520de3a18e5e111b5eaab095312d7fe84',
        value: '0x' + (130000000000000n).toString(16),
        data: encodeFunctionData({ abi: parseAbi(['function submit(address)']), functionName: 'submit', args: [FRIEND] }) }],
    }),
  },
  {
    id: 'CAL-V4-TWO', stratum: 'AMBIGUOUS_OR_PARTIAL', name: 'Arbitrum Permit2 + partial V4 execution',
    expectedVerdicts: ['HIGH_RISK'], expectedCounterparty: 'RECOGNIZED_PROTOCOL_ROLE',
    expectedExposure: 'BROAD_TIME_BOUNDED', expectedConfidence: 'PARTIAL_DECODE',
    requiredFindingIds: ['MULTICALL_HIDDEN_UNLIMITED_APPROVAL', 'PARTIAL_PROTOCOL_DECODE'],
    request: makeReq('CAL-V4-TWO', { method: 'wallet_sendCalls', chainIdHex: '0xa4b1',
      params: [{ from: OWNER, chainId: '0xa4b1', calls: [
        { to: PERMIT2, data: encodeFunctionData({ abi: ABI, functionName: 'approve',
          args: [USDC_ARBITRUM, UNISWAP_ROUTER_ARBITRUM_V2_1_2, MAX_UINT160, FUTURE_EXPIRY] }) },
        { to: UNISWAP_ROUTER_ARBITRUM_V2_1_2, data: encodeFunctionData({ abi: ABI, functionName: 'execute',
          args: ['0x10', [encodeAbiParameters(parseAbiParameters('bytes, bytes[]'), ['0x06', ['0x']])]] }) },
      ] }],
    }),
  },
];

export async function runCalibrationEvaluation(): Promise<CalibrationSummary> {
  const rows: CalibrationEvalRow[] = [];

  for (const fx of CALIBRATION_CORPUS) {
    const res = await analyzeRequest(fx.request, {
      mainnetPolicy: true,
      nowMs: NOW_MS,
      ...fx.options,
    });

    const verdictMatched = fx.expectedVerdicts.includes(res.verdict);
    const counterpartyMatched =
      res.assessment?.counterparty.classification === fx.expectedCounterparty;
    const exposureMatched =
      res.assessment?.exposure.classification === fx.expectedExposure;
    const confidenceMatched =
      res.assessment?.confidence.classification === fx.expectedConfidence;

    const findingIds = new Set(res.findings.map((f) => f.id));
    const findingsPreserved = (fx.requiredFindingIds ?? []).every((id) =>
      findingIds.has(id),
    );
    const simulationFalseVerified = res.assessment?.simulationPerformed === false;

    const allPassed =
      verdictMatched &&
      counterpartyMatched &&
      exposureMatched &&
      confidenceMatched &&
      findingsPreserved &&
      simulationFalseVerified;

    rows.push({
      id: fx.id,
      stratum: fx.stratum,
      name: fx.name,
      expectedVerdicts: fx.expectedVerdicts,
      actualVerdict: res.verdict,
      findingIds: res.findings.map((finding) => finding.id),
      verdictMatched,
      counterpartyMatched,
      exposureMatched,
      confidenceMatched,
      findingsPreserved,
      simulationFalseVerified,
      allPassed,
    });
  }

  const passedCount = rows.filter((r) => r.allPassed).length;
  const attackRows = rows.filter((r) => r.stratum === 'CONFIRMED_DANGEROUS');
  const attackMissCount = attackRows.filter(
    (r) => r.actualVerdict !== 'HIGH_RISK' && r.actualVerdict !== 'KNOWN_MALICIOUS',
  ).length;
  const defiRows = rows.filter((r) => r.stratum === 'LEGITIMATE_BROAD_DEFI');
  const defiCalibrationPassCount = defiRows.filter((r) => r.allPassed).length;

  return {
    version: '0.6.0-rc.1-calibration',
    evaluatedAt: new Date().toISOString(),
    totalFixtures: rows.length,
    passedCount,
    attackMissCount,
    defiCalibrationPassCount,
    rows,
  };
}

export function renderCalibrationMarkdown(summary: CalibrationSummary): string {
  const defiTotal = summary.rows.filter((r) => r.stratum === 'LEGITIMATE_BROAD_DEFI').length;
  const attackTotal = summary.rows.filter((r) => r.stratum === 'CONFIRMED_DANGEROUS').length;
  const ordinary = summary.rows.filter((r) => r.stratum === 'ORDINARY_LEGITIMATE');
  const notices = summary.rows.filter((r) => r.stratum === 'LEGITIMATE_BROAD_DEFI' && r.actualVerdict === 'PERMISSION_NOTICE');
  const lines = [
    '# Approval Lens Risk Calibration Evaluation Report',
    '',
    `> Evaluated \`${summary.totalFixtures}\` 4-strata scenarios (\`version: ${summary.version}\`).`,
    '> The legacy 64-fixture baseline in [BENCHMARK.md](BENCHMARK.md) remains preserved separately without weakening attack expectations.',
    '',
    '## Summary',
    '',
    `- **Passed checks:** ${summary.passedCount} / ${summary.totalFixtures}`,
    `- **Legitimate broad-permission DeFi matching policy:** ${summary.defiCalibrationPassCount} / ${defiTotal}`,
    `- **Ordinary reviews above UNDERSTOOD:** ${ordinary.filter(r => r.actualVerdict !== 'UNDERSTOOD').length} / ${ordinary.length}`,
    `- **Broad permission notices:** ${notices.length} / ${defiTotal}`,
    `- **Confirmed dangerous misses (must be 0):** ${summary.attackMissCount} / ${attackTotal}`,
    '',
    '## Results by Scenario',
    '',
    '| ID | Stratum | Scenario | Expected | Actual | Counterparty | Exposure | Confidence | Findings Preserved | Pass |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |',
    ...summary.rows.map(
      (r) =>
        `| \`${r.id}\` | \`${r.stratum}\` | ${r.name} | \`${r.expectedVerdicts.join(' / ')}\` | \`${r.actualVerdict}\` | ${r.counterpartyMatched ? 'PASS' : 'FAIL'} | ${r.exposureMatched ? 'PASS' : 'FAIL'} | ${r.confidenceMatched ? 'PASS' : 'FAIL'} | ${r.findingsPreserved ? 'PASS' : 'FAIL'} | ${r.allPassed ? 'PASS' : 'FAIL'} |`,
    ),
    '',
  ];
  return `${lines.join('\n')}\n`;
}
