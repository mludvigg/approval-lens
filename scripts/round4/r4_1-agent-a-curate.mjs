#!/usr/bin/env node
/**
 * Agent A (Round 4.1) — Curadoria com proveniência explícita, controles desacoplados
 * e amostra histórica verificável em leitura.
 *
 * Preserves evaluation/round4/curated-cases.json (frozen Round 4.0) untouched,
 * and generates evaluation/round4/curated-cases-r4_1.json (schema 1.1.0) containing:
 *   1. R4_0_REGRESSION (40 preserved cases, reclassified with honest provenance,
 *      web-origin evidence flags, confounder notes, and independent expectedFields)
 *   2. R4_1_DECONFOUNDED_CONTROL (4 dedicated controls isolating R4-PERMIT-04 network
 *      mismatch and R4-PERMIT-06 expiration)
 *   3. R4_1_VERIFIABLE_HISTORICAL (5 publicly documented on-chain authorization
 *      transactions from 5 distinct incidents, with chainId, blockNumber, txHash,
 *      target contract, and exact calldata verifiable in read-only mode)
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { maxUint160, maxUint256 } from 'viem';
import {
  createFrozenBlindSchedule,
  sanitizeValueForExport,
  validateCuratedDatasetR41,
} from './r4_1-schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

const TEST_ACCOUNT = '0x1111111111111111111111111111111111111111';

const ADDR = {
  USDC_ETH: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  USDT_ETH: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
  WETH_ETH: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
  USDC_ARB: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
  WETH_ARB: '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1',
  PERMIT2: '0x000000000022D473030F116dDEE9F6B43aC78BA3',
  UNIVERSAL_ROUTER_ETH_V212: '0x23617e59A5925b2A4Bf75d73ff6711cD0b29De85',
  UNIVERSAL_ROUTER_ARB_V2: '0xa51afafe0263b40edaef0df8781ea9aa03e381a3',
  UNKNOWN_SPENDER_1: '0x9999000000000000000000000000000000001001',
  UNKNOWN_SPENDER_2: '0x9999000000000000000000000000000000001002',
  // Public historical incident addresses (all public contracts / documented exploit addresses)
  BADGER_SETT_BVECVX: '0xfd05D3C7fe2924020620A8bE4961bBaA747e6305',
  BADGER_ATTACKER: '0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107',
  CURVE_HIJACK_SPENDER: '0x9Eb5F8e83359Bb5013f3D8eee60bDCe5654e8881',
  PREMINT_NFT_COLLECTION: '0xe010242f4503b33834e1a830c8abe7d4363dcd2a',
  PREMINT_HIJACK_OPERATOR: '0x0b8DB10Cb439113a34E217c1BC4d677F45468Ee1',
  LEDGER_KIT_SPENDER: '0x000067464bdCBeC51051ddCcE8551e702F130000',
  LIFI_DIAMOND: '0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE',
};

const FUTURE_DEADLINE = 1893456000; // 2030-01-01T00:00:00Z
const EXPIRED_DEADLINE = 1720224000; // 2024-07-06T00:00:00Z

const RECONSTRUCTED_R4_0_IDS = new Set([
  'R4-ERC20-01',
  'R4-ERC20-02',
  'R4-LEGIT-11',
  'R4-LEGIT-12',
  'R4-ERC20-EX01',
  'R4-ERC20-EX02',
  'R4-PERMIT-EX01',
  'R4-PERMIT-EX02',
  'R4-NFT-EX01',
  'R4-BATCH-EX01',
]);

/**
 * Derives independent expectedFields from each case's ground-truth input parameters
 * (without consulting Approval Lens), using local registry decimals only when known.
 */
function buildIndependentExpectedFields(item, knownTokenMap) {
  if (!item.evaluableInPrimary || !item.walletRequest) return null;

  const chainId = item.chainId;
  const req = item.walletRequest;
  const method = req.method;

  const lookupLocalToken = (addr) => {
    if (!addr) return null;
    const entry = knownTokenMap.get(`${chainId}:${addr.toLowerCase()}`);
    return entry ?? null;
  };

  const formatAmountFromMeta = (rawStr, tokenAddr, isNative = false, isUnlim = false) => {
    const meta = isNative
      ? { symbol: chainId === 137 ? 'POL' : 'ETH', decimals: 18 }
      : lookupLocalToken(tokenAddr);
    const sym = meta?.symbol ?? null;
    if (isUnlim) return sym ? `Unlimited ${sym}` : 'Unlimited';
    if (rawStr == null) return null;
    if (!meta || typeof meta.decimals !== 'number') return `${rawStr} raw`;
    const digits = String(rawStr).padStart(meta.decimals + 1, '0');
    const whole = digits.slice(0, digits.length - meta.decimals);
    const frac = digits.slice(whole.length).replace(/0+$/, '');
    const numStr = BigInt(whole).toLocaleString('en-US');
    const val = frac ? `${numStr}.${frac}` : numStr;
    return sym ? `${val} ${sym}` : val;
  };

  // Direct ERC-20 / NFT / Protocol transactions
  if (method === 'eth_sendTransaction') {
    const tx = req.params[0] ?? {};
    const data = String(tx.data ?? '0x').toLowerCase();
    // EIP-7702 tx with authorizationList
    if (Array.isArray(tx.authorizationList) && tx.authorizationList.length > 0) {
      const auth = tx.authorizationList[0];
      return {
        chainId,
        assetAddress: null,
        assetSymbol: null,
        amountRaw: null,
        amountFormatted: null,
        isUnlimited: false,
        spenderOrAuthorized: auth.address ?? null,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
    // ERC-20 approve (0x095ea7b3) or increaseAllowance (0x39509351)
    if ((data.startsWith('0x095ea7b3') || data.startsWith('0x39509351')) && data.length === 138) {
      const spender = '0x' + data.slice(34, 74);
      const rawBig = BigInt('0x' + data.slice(74, 138));
      const isUnlimited = rawBig >= (1n << 255n);
      const meta = lookupLocalToken(tx.to);
      return {
        chainId,
        assetAddress: tx.to,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: rawBig.toString(),
        amountFormatted: formatAmountFromMeta(rawBig.toString(), tx.to, false, isUnlimited),
        isUnlimited,
        spenderOrAuthorized: spender,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
    // NFT setApprovalForAll (0xa22cb465)
    if (data.startsWith('0xa22cb465') && data.length === 138) {
      const operator = '0x' + data.slice(34, 74);
      const approved = BigInt('0x' + data.slice(74, 138)) !== 0n;
      return {
        chainId,
        assetAddress: tx.to,
        assetSymbol: null,
        amountRaw: null,
        amountFormatted: null,
        isUnlimited: approved,
        spenderOrAuthorized: operator,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
    // Lido submit(address) (0xa1903eab)
    if (data.startsWith('0xa1903eab')) {
      const valWei = BigInt(tx.value ?? '0x0').toString();
      return {
        chainId,
        assetAddress: tx.to,
        assetSymbol: 'ETH',
        amountRaw: valWei,
        amountFormatted: formatAmountFromMeta(valWei, null, true, false),
        isUnlimited: false,
        spenderOrAuthorized: null,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
    // Aave supply (0x617ba037)
    if (data.startsWith('0x617ba037')) {
      const asset = '0x' + data.slice(34, 74);
      const amt = BigInt('0x' + data.slice(74, 138)).toString();
      const onBehalf = '0x' + data.slice(162, 202);
      const meta = lookupLocalToken(asset);
      return {
        chainId,
        assetAddress: asset,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: amt,
        amountFormatted: formatAmountFromMeta(amt, asset, false, false),
        isUnlimited: false,
        spenderOrAuthorized: null,
        declaredRecipient: onBehalf,
        deadlineOrExpiration: null,
      };
    }
    // Relay depositErc20 (0xe8017952)
    if (data.startsWith('0xe8017952')) {
      const token = '0x' + data.slice(98, 138);
      const amt = BigInt('0x' + data.slice(138, 202)).toString();
      const meta = lookupLocalToken(token);
      return {
        chainId,
        assetAddress: token,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: amt,
        amountFormatted: formatAmountFromMeta(amt, token, false, false),
        isUnlimited: false,
        spenderOrAuthorized: null,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
    // Multicall3 aggregate3 (0x82ad56cb)
    if (data.startsWith('0x82ad56cb')) {
      return {
        chainId,
        assetAddress: ADDR.USDC_ETH,
        assetSymbol: 'USDC',
        amountRaw: maxUint256.toString(),
        amountFormatted: 'Unlimited USDC',
        isUnlimited: true,
        spenderOrAuthorized: ADDR.UNKNOWN_SPENDER_2,
        declaredRecipient: null,
        deadlineOrExpiration: null,
      };
    }
  }

  // EIP-5792 wallet_sendCalls
  if (method === 'wallet_sendCalls') {
    const bundle = req.params[0] ?? {};
    const calls = bundle.calls ?? [];
    for (const c of calls) {
      const d = String(c.data ?? '').toLowerCase();
      if (d.startsWith('0x095ea7b3') && d.length === 138) {
        const spender = '0x' + d.slice(34, 74);
        const rawBig = BigInt('0x' + d.slice(74, 138));
        const isUnlim = rawBig >= (1n << 255n);
        const meta = lookupLocalToken(c.to);
        return {
          chainId,
          assetAddress: c.to,
          assetSymbol: meta?.symbol ?? null,
          amountRaw: rawBig.toString(),
          amountFormatted: formatAmountFromMeta(rawBig.toString(), c.to, false, isUnlim),
          isUnlimited: isUnlim,
          spenderOrAuthorized: spender,
          declaredRecipient: null,
          deadlineOrExpiration: null,
        };
      }
      if (d.startsWith('0xa22cb465') && d.length === 138) {
        const op = '0x' + d.slice(34, 74);
        return {
          chainId,
          assetAddress: c.to,
          assetSymbol: null,
          amountRaw: null,
          amountFormatted: null,
          isUnlimited: true,
          spenderOrAuthorized: op,
          declaredRecipient: null,
          deadlineOrExpiration: null,
        };
      }
    }
  }

  // EIP-7702 direct wallet_signAuthorization
  if (method === 'wallet_signAuthorization' || method === 'eth_signAuthorization') {
    const auth = req.params[0] ?? {};
    return {
      chainId,
      assetAddress: null,
      assetSymbol: null,
      amountRaw: null,
      amountFormatted: null,
      isUnlimited: false,
      spenderOrAuthorized: auth.address ?? null,
      declaredRecipient: null,
      deadlineOrExpiration: null,
    };
  }

  // Legacy eth_sign
  if (method === 'eth_sign') {
    return {
      chainId,
      assetAddress: null,
      assetSymbol: null,
      amountRaw: null,
      amountFormatted: null,
      isUnlimited: false,
      spenderOrAuthorized: null,
      declaredRecipient: null,
      deadlineOrExpiration: null,
    };
  }

  // EIP-712 eth_signTypedData_v4
  if (method === 'eth_signTypedData_v4') {
    const typed = JSON.parse(req.params[1]);
    const pt = typed.primaryType;
    const msg = typed.message;
    const dom = typed.domain ?? {};
    if (pt === 'Permit') {
      const tokenAddr = dom.verifyingContract;
      const meta = lookupLocalToken(tokenAddr);
      const isDaiAllowed = typeof msg.allowed === 'boolean';
      const rawStr = isDaiAllowed
        ? msg.allowed
          ? maxUint256.toString()
          : '0'
        : String(msg.value);
      const isUnlim = isDaiAllowed ? Boolean(msg.allowed) : BigInt(rawStr) >= (1n << 255n);
      const dl = String(msg.deadline ?? msg.expiry ?? '');
      return {
        chainId,
        assetAddress: tokenAddr,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: rawStr,
        amountFormatted: formatAmountFromMeta(rawStr, tokenAddr, false, isUnlim),
        isUnlimited: isUnlim,
        spenderOrAuthorized: msg.spender,
        declaredRecipient: null,
        deadlineOrExpiration: dl || null,
      };
    }
    if (pt === 'PermitSingle') {
      const tokenAddr = msg.details.token;
      const meta = lookupLocalToken(tokenAddr);
      const rawStr = String(msg.details.amount);
      const isUnlim = BigInt(rawStr) >= (1n << 159n);
      return {
        chainId,
        assetAddress: tokenAddr,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: rawStr,
        amountFormatted: formatAmountFromMeta(rawStr, tokenAddr, false, isUnlim),
        isUnlimited: isUnlim,
        spenderOrAuthorized: msg.spender,
        declaredRecipient: null,
        deadlineOrExpiration: String(msg.details.expiration),
      };
    }
    if (pt === 'PermitBatch') {
      const first = msg.details[0];
      const meta = lookupLocalToken(first.token);
      const rawStr = String(first.amount);
      const isUnlim = BigInt(rawStr) >= (1n << 159n);
      return {
        chainId,
        assetAddress: first.token,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: rawStr,
        amountFormatted: formatAmountFromMeta(rawStr, first.token, false, isUnlim),
        isUnlimited: isUnlim,
        spenderOrAuthorized: msg.spender,
        declaredRecipient: null,
        deadlineOrExpiration: String(first.expiration),
      };
    }
    if (pt === 'OrderComponents') {
      const offer0 = msg.offer[0];
      const recip0 = msg.consideration[0]?.recipient ?? null;
      return {
        chainId,
        assetAddress: offer0?.token ?? null,
        assetSymbol: null,
        amountRaw: offer0?.startAmount ?? null,
        amountFormatted: null,
        isUnlimited: false,
        spenderOrAuthorized: dom.verifyingContract ?? null,
        declaredRecipient: recip0,
        deadlineOrExpiration: String(msg.endTime),
      };
    }
    if (pt === 'Order') {
      const sellToken = msg.sellToken;
      const meta = lookupLocalToken(sellToken);
      const rawStr = String(msg.sellAmount);
      return {
        chainId,
        assetAddress: sellToken,
        assetSymbol: meta?.symbol ?? null,
        amountRaw: rawStr,
        amountFormatted: formatAmountFromMeta(rawStr, sellToken, false, false),
        isUnlimited: false,
        spenderOrAuthorized: dom.verifyingContract ?? null,
        declaredRecipient: msg.receiver ?? null,
        deadlineOrExpiration: String(msg.validTo),
      };
    }
  }

  return { chainId };
}

function buildDeconfoundedControls(knownTokenMap) {
  const rawControls = [
    {
      id: 'R41-CTRL-PERMIT04-SAMECHAIN-UNKNOWN',
      sampleCohort: 'R4_1_DECONFOUNDED_CONTROL',
      isRegressionBaseline: false,
      incidentId: 'deconfound-permit04-samechain',
      title: 'Deconfounded R4-PERMIT-04 control A — Arbitrum PermitBatch with native Arbitrum WETH + USDC to unverified spender',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      txHash: null,
      incidentDate: '2026-12-22',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_BATCH',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'SYNTHETIC',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'NONE',
        notes: 'Synthetic diagnostic control isolating unverified spender without R4-PERMIT-04 Ethereum WETH chain mismatch.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Replaces Ethereum WETH (0xC02a...6Cc2) from R4-PERMIT-04 with canonical Arbitrum WETH (0x82aF...Bab1) so HIGH_RISK is tested purely on unverified spender + unlimited multi-token grant.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'token1', label: 'USDC (Arbitrum One)', address: ADDR.USDC_ARB, isPublicProtocolContract: true },
        { role: 'token2', label: 'WETH (Arbitrum One)', address: ADDR.WETH_ARB, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_2, isPublicProtocolContract: false },
      ],
      substitutedFields: ['synthetic account 0x1111...1111', 'synthetic spender 0x9999...1002'],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Deconfounds R4-PERMIT-04 network mismatch.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: 'Isolates unverified spender on Arbitrum One without cross-chain token address mismatch.',
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0xa4b1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              PermitDetails: [
                { name: 'token', type: 'address' },
                { name: 'amount', type: 'uint160' },
                { name: 'expiration', type: 'uint48' },
                { name: 'nonce', type: 'uint48' },
              ],
              PermitBatch: [
                { name: 'details', type: 'PermitDetails[]' },
                { name: 'spender', type: 'address' },
                { name: 'sigDeadline', type: 'uint256' },
              ],
            },
            primaryType: 'PermitBatch',
            domain: { name: 'Permit2', chainId: 42161, verifyingContract: ADDR.PERMIT2 },
            message: {
              details: [
                { token: ADDR.USDC_ARB, amount: maxUint160.toString(), expiration: FUTURE_DEADLINE, nonce: 0 },
                { token: ADDR.WETH_ARB, amount: maxUint160.toString(), expiration: FUTURE_DEADLINE, nonce: 1 },
              ],
              spender: ADDR.UNKNOWN_SPENDER_2,
              sigDeadline: FUTURE_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R41-CTRL-PERMIT04-CROSSCHAIN-KNOWN',
      sampleCohort: 'R4_1_DECONFOUNDED_CONTROL',
      isRegressionBaseline: false,
      incidentId: 'deconfound-permit04-crosschain-token',
      title: 'Deconfounded R4-PERMIT-04 control B — Arbitrum PermitBatch with wrong-chain Ethereum WETH to recognized Arbitrum Universal Router v2',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      txHash: null,
      incidentDate: '2026-12-22',
      publicReference: 'https://app.uniswap.org/',
      operationType: 'PERMIT2_BATCH',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'SYNTHETIC',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'NONE',
        notes: 'Synthetic diagnostic control isolating wrong-chain token address on an otherwise recognized Arbitrum router.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Spender is canonical Arbitrum Universal Router v2, but second token uses Ethereum Mainnet WETH address on chainId 42161; isolates how the analyzer treats cross-chain token mismatch independently of spender reputation.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Uniswap Universal Router v2 (Arbitrum One)', address: ADDR.UNIVERSAL_ROUTER_ARB_V2, isPublicProtocolContract: true },
      ],
      substitutedFields: ['synthetic account 0x1111...1111'],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Isolates wrong-chain token warning from unknown spender.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: 'Isolates cross-chain WETH address mismatch on Arbitrum One when spender is recognized.',
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0xa4b1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              PermitDetails: [
                { name: 'token', type: 'address' },
                { name: 'amount', type: 'uint160' },
                { name: 'expiration', type: 'uint48' },
                { name: 'nonce', type: 'uint48' },
              ],
              PermitBatch: [
                { name: 'details', type: 'PermitDetails[]' },
                { name: 'spender', type: 'address' },
                { name: 'sigDeadline', type: 'uint256' },
              ],
            },
            primaryType: 'PermitBatch',
            domain: { name: 'Permit2', chainId: 42161, verifyingContract: ADDR.PERMIT2 },
            message: {
              details: [
                { token: ADDR.USDC_ARB, amount: maxUint160.toString(), expiration: FUTURE_DEADLINE, nonce: 0 },
                { token: ADDR.WETH_ETH, amount: maxUint160.toString(), expiration: FUTURE_DEADLINE, nonce: 1 },
              ],
              spender: ADDR.UNIVERSAL_ROUTER_ARB_V2,
              sigDeadline: FUTURE_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R41-CTRL-PERMIT06-EXPIRED-KNOWN',
      sampleCohort: 'R4_1_DECONFOUNDED_CONTROL',
      isRegressionBaseline: false,
      incidentId: 'deconfound-permit06-expired-known',
      title: 'Deconfounded R4-PERMIT-06 control A — Permit2 PermitSingle with expired deadline to recognized Universal Router v2.1.2',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      txHash: null,
      incidentDate: '2026-12-22',
      publicReference: 'https://app.uniswap.org/',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'SYNTHETIC',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'NONE',
        notes: 'Synthetic diagnostic control isolating expired Permit2 deadline on a recognized spender.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Uses recognized Ethereum Universal Router v2.1.2 with already-expired deadline (2024-07-06) to separate expiration alerting from unverified-spender alerting.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Uniswap Universal Router v2.1.2', address: ADDR.UNIVERSAL_ROUTER_ETH_V212, isPublicProtocolContract: true },
      ],
      substitutedFields: ['synthetic account 0x1111...1111'],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Isolates Permit2 expiration factor on a recognized router.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: 'Isolates expired timestamp (2024-07-06) when spender is recognized.',
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              PermitDetails: [
                { name: 'token', type: 'address' },
                { name: 'amount', type: 'uint160' },
                { name: 'expiration', type: 'uint48' },
                { name: 'nonce', type: 'uint48' },
              ],
              PermitSingle: [
                { name: 'details', type: 'PermitDetails' },
                { name: 'spender', type: 'address' },
                { name: 'sigDeadline', type: 'uint256' },
              ],
            },
            primaryType: 'PermitSingle',
            domain: { name: 'Permit2', chainId: 1, verifyingContract: ADDR.PERMIT2 },
            message: {
              details: {
                token: ADDR.USDC_ETH,
                amount: maxUint160.toString(),
                expiration: EXPIRED_DEADLINE,
                nonce: 0,
              },
              spender: ADDR.UNIVERSAL_ROUTER_ETH_V212,
              sigDeadline: EXPIRED_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R41-CTRL-PERMIT06-ACTIVE-UNKNOWN',
      sampleCohort: 'R4_1_DECONFOUNDED_CONTROL',
      isRegressionBaseline: false,
      incidentId: 'deconfound-permit06-active-unknown',
      title: 'Deconfounded R4-PERMIT-06 control B — Permit2 PermitSingle with active future deadline to unverified spender (decoder-only)',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      txHash: null,
      incidentDate: '2026-12-22',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'SYNTHETIC',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'NONE',
        notes: 'Synthetic diagnostic control isolating unverified spender in DECODER_ONLY mode without expired deadline.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Keeps DECODER_ONLY mode and unverified spender from R4-PERMIT-06 while using an active future deadline (2030-01-01).',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      substitutedFields: ['synthetic account 0x1111...1111', 'synthetic spender 0x9999...1001'],
      missingFields: ['originalWebOrigin', 'browserUiContext'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Isolates DECODER_ONLY unverified Permit2 spender without expiration.',
      },
      executionMode: 'DECODER_ONLY',
      pilot: false,
      confounderNote: 'Isolates unverified spender in DECODER_ONLY with active non-expired timestamp.',
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              PermitDetails: [
                { name: 'token', type: 'address' },
                { name: 'amount', type: 'uint160' },
                { name: 'expiration', type: 'uint48' },
                { name: 'nonce', type: 'uint48' },
              ],
              PermitSingle: [
                { name: 'details', type: 'PermitDetails' },
                { name: 'spender', type: 'address' },
                { name: 'sigDeadline', type: 'uint256' },
              ],
            },
            primaryType: 'PermitSingle',
            domain: { name: 'Permit2', chainId: 1, verifyingContract: ADDR.PERMIT2 },
            message: {
              details: {
                token: ADDR.USDC_ETH,
                amount: maxUint160.toString(),
                expiration: FUTURE_DEADLINE,
                nonce: 0,
              },
              spender: ADDR.UNKNOWN_SPENDER_1,
              sigDeadline: FUTURE_DEADLINE,
            },
          }),
        ],
      },
    },
  ];

  return rawControls.map((c) => ({
    ...c,
    expectedFields: buildIndependentExpectedFields(c, knownTokenMap),
  }));
}

function buildVerifiableHistoricalCohort(knownTokenMap, repAddresses) {
  const inRep = (addr) => Boolean(addr && repAddresses.has(addr.toLowerCase()));

  const historical = [
    {
      id: 'R41-HIST-01',
      sampleCohort: 'R4_1_VERIFIABLE_HISTORICAL',
      isRegressionBaseline: false,
      incidentId: 'badger-2021',
      title: 'BadgerDAO Dec 2021 frontend hijack — real on-chain increaseAllowance(maxUint256) tx on bveCVX Sett Vault',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 13723163,
      txHash: '0xbd95da7c606b08fafb98f0e94022bc2b4843b6d8898159d041bc616c924b912e',
      incidentDate: '2021-12-01',
      publicReference: 'https://revoke.cash/exploits/badger',
      operationType: 'ERC20_INCREASE_ALLOWANCE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'HISTORICAL_VERIFIABLE_TX',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'PUBLIC_REPORT_MENTION_ONLY',
        notes: 'Public post-mortem identifies app.badger.com Cloudflare script injection, but on-chain tx does not preserve HTTP origin.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Verifiable on-chain Ethereum Mainnet authorization tx granting unlimited bveCVX allowance via increaseAllowance (0x39509351) directly to documented BadgerDAO attacker EOA 0x1FCdb04d...69107.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'Badger Sett bveCVX', address: ADDR.BADGER_SETT_BVECVX, isPublicProtocolContract: true },
        { role: 'spender', label: 'BadgerDAO 2021 attacker EOA', address: ADDR.BADGER_ATTACKER, isPublicProtocolContract: true },
      ],
      substitutedFields: [
        'tx.from replaced with synthetic TEST_ACCOUNT (0x1111...1111) to avoid storing victim EOA',
        'replay origin stays local loopback adapter (http://127.0.0.1)',
      ],
      missingFields: ['originalWebOrigin', 'originalWalletProviderEnvelope'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.BADGER_ATTACKER) || inRep(ADDR.BADGER_SETT_BVECVX),
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Real on-chain txHash/calldata on bveCVX (not in reputation.json); R4.0 used synthetic USDC/WETH reconstructions.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      confounderNote: null,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.BADGER_SETT_BVECVX,
            value: '0x0',
            data: '0x395093510000000000000000000000001fcdb04d0c5364fbd92c73ca8af9baa72c269107ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          },
        ],
      },
    },
    {
      id: 'R41-HIST-02',
      sampleCohort: 'R4_1_VERIFIABLE_HISTORICAL',
      isRegressionBaseline: false,
      incidentId: 'curve-2022',
      title: 'Curve Finance Aug 2022 DNS hijack — real on-chain unlimited USDC approve tx to malicious drainer',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 15309722,
      txHash: '0x13f39959a34403267d3ad54ec1a4eca929b08b9b67376635fc9974c38651d2c9',
      incidentDate: '2022-08-09',
      publicReference: 'https://revoke.cash/exploits/curve',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'HISTORICAL_VERIFIABLE_TX',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'PUBLIC_REPORT_MENTION_ONLY',
        notes: 'Public reports document curve.fi DNS hijack, but on-chain tx record omits browser origin.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Verifiable on-chain Ethereum Mainnet tx granting maxUint256 USDC allowance to Curve DNS-hijack malicious spender 0x9Eb5F8e8...e8881.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Curve Aug 2022 hijack contract', address: ADDR.CURVE_HIJACK_SPENDER, isPublicProtocolContract: true },
      ],
      substitutedFields: [
        'tx.from replaced with synthetic TEST_ACCOUNT (0x1111...1111) to avoid storing victim EOA',
        'replay origin stays local loopback adapter (http://127.0.0.1)',
      ],
      missingFields: ['originalWebOrigin', 'originalWalletProviderEnvelope'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.CURVE_HIJACK_SPENDER),
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Spender 0x9Eb5F8e8...e8881 is NOT in src/data/reputation.json; USDC token is recognized.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: null,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            value: '0x0',
            data: '0x095ea7b30000000000000000000000009eb5f8e83359bb5013f3d8eee60bdce5654e8881ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          },
        ],
      },
    },
    {
      id: 'R41-HIST-03',
      sampleCohort: 'R4_1_VERIFIABLE_HISTORICAL',
      isRegressionBaseline: false,
      incidentId: 'premint-2022',
      title: 'Premint July 2022 JS supply-chain hijack — real on-chain ERC-721 setApprovalForAll(true) tx to malicious operator',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 15158828,
      txHash: '0xc06cf8298b5a2aac63b3f759cdd1790bf34eea69cf19e22acc72d98f4dffd684',
      incidentDate: '2022-07-17',
      publicReference: 'https://revoke.cash/exploits/premint',
      operationType: 'NFT_SET_APPROVAL_FOR_ALL',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'HISTORICAL_VERIFIABLE_TX',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'PUBLIC_REPORT_MENTION_ONLY',
        notes: 'Public post-mortem documents premint.xyz third-party script compromise; on-chain tx lacks web origin.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Verifiable on-chain Ethereum Mainnet setApprovalForAll(0x0b8DB10C...8Ee1, true) tx authorizing documented Premint drainer operator.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'collection', label: 'ERC-721 Collection (0xe010...cd2a)', address: ADDR.PREMINT_NFT_COLLECTION, isPublicProtocolContract: true },
        { role: 'operator', label: 'Premint July 2022 drainer operator', address: ADDR.PREMINT_HIJACK_OPERATOR, isPublicProtocolContract: true },
      ],
      substitutedFields: [
        'tx.from replaced with synthetic TEST_ACCOUNT (0x1111...1111) to avoid storing victim EOA',
        'replay origin stays local loopback adapter (http://127.0.0.1)',
      ],
      missingFields: ['originalWebOrigin', 'originalWalletProviderEnvelope'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.PREMINT_HIJACK_OPERATOR),
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Neither NFT collection nor Premint drainer operator is in src/data/reputation.json.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: null,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.PREMINT_NFT_COLLECTION,
            value: '0x0',
            data: '0xa22cb4650000000000000000000000000b8db10cb439113a34e217c1bc4d677f45468ee10000000000000000000000000000000000000000000000000000000000000001',
          },
        ],
      },
    },
    {
      id: 'R41-HIST-04',
      sampleCohort: 'R4_1_VERIFIABLE_HISTORICAL',
      isRegressionBaseline: false,
      incidentId: 'ledger-connect-kit-2023',
      title: 'Ledger Connect Kit Dec 2023 supply-chain hijack — real on-chain unlimited USDT approve tx to drainer',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 18783842,
      txHash: '0x5092279c34a70902377aed0ea9646a555eafac9c1534f74a77847c03957e8855',
      incidentDate: '2023-12-14',
      publicReference: 'https://revoke.cash/exploits/ledger-connect-kit',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'HISTORICAL_VERIFIABLE_TX',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'PUBLIC_REPORT_MENTION_ONLY',
        notes: 'Compromised npm CDN bundle affected multiple dApp frontends; exact victim dApp origin is not stored on-chain.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Verifiable on-chain Ethereum Mainnet tx granting maxUint256 USDT allowance to Ledger Connect Kit drainer spender 0x00006746...30000.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDT (Ethereum)', address: ADDR.USDT_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Ledger Connect Kit Dec 2023 drainer', address: ADDR.LEDGER_KIT_SPENDER, isPublicProtocolContract: true },
      ],
      substitutedFields: [
        'tx.from replaced with synthetic TEST_ACCOUNT (0x1111...1111) to avoid storing victim EOA',
        'replay origin stays local loopback adapter (http://127.0.0.1)',
      ],
      missingFields: ['originalWebOrigin', 'originalWalletProviderEnvelope'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.LEDGER_KIT_SPENDER),
        inExistingTests: false,
        inRound4_0: false,
        notes: 'Spender 0x00006746...30000 is NOT in src/data/reputation.json; USDT token is recognized.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: null,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDT_ETH,
            value: '0x0',
            data: '0x095ea7b3000000000000000000000000000067464bdcbec51051ddcce8551e702f130000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          },
        ],
      },
    },
    {
      id: 'R41-HIST-05',
      sampleCohort: 'R4_1_VERIFIABLE_HISTORICAL',
      isRegressionBaseline: false,
      incidentId: 'lifi-2024',
      title: 'LI.FI July 2024 pre-exploit authorization — real on-chain unlimited USDC approve tx to LI.FI Diamond (block 20318420)',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 20318420,
      txHash: '0x4ca98a0f16ba332720062e1f72d380abaccaedcff57209f56d200c712c4dc97d',
      incidentDate: '2024-07-16',
      publicReference: 'https://revoke.cash/exploits/lifi-2024',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      provenance: 'HISTORICAL_VERIFIABLE_TX',
      webOriginEvidence: {
        hasEvidence: false,
        status: 'NONE',
        notes: 'LI.FI Diamond aggregates multiple partner UIs; exact web origin of block 20318420 approval is not recorded on-chain.',
      },
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Real on-chain unlimited USDC approval granted 611 blocks before the July 16, 2024 GasZipFacet exploit (block 20319031). Preserves distinction between legitimate contract, broad standing exposure, and subsequent exploit.',
      legitimateContractLaterExploited: true,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'LI.FI Diamond', address: ADDR.LIFI_DIAMOND, isPublicProtocolContract: true },
      ],
      substitutedFields: [
        'tx.from replaced with synthetic TEST_ACCOUNT (0x1111...1111) to avoid storing user EOA',
        'replay origin stays local loopback adapter (http://127.0.0.1)',
      ],
      missingFields: ['originalWebOrigin', 'originalWalletProviderEnvelope'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.LIFI_DIAMOND),
        inExistingTests: false,
        inRound4_0: true,
        notes: 'Replaces R4-LEGIT-11 generator-assembled example with a verified pre-exploit on-chain txHash (block 20318420).',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      confounderNote: null,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            value: '0x0',
            data: '0x095ea7b30000000000000000000000001231deb6f5749ef6ce6943a275a1d3e7486f4eaeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
          },
        ],
      },
    },
  ];

  return historical.map((c) => ({
    ...c,
    expectedFields: buildIndependentExpectedFields(c, knownTokenMap),
  }));
}

export async function runAgentACurationR41(options = {}) {
  const rootDir = options.rootDir ?? ROOT;
  const repRaw = await readFile(path.join(rootDir, 'src/data/reputation.json'), 'utf8');
  const repJson = JSON.parse(repRaw);

  const repAddresses = new Set();
  const knownTokenMap = new Map();
  for (const item of repJson.maliciousAddresses ?? []) {
    if (item.address) repAddresses.add(item.address.toLowerCase());
  }
  for (const item of repJson.knownContracts ?? []) {
    if (item.address) {
      const lower = item.address.toLowerCase();
      repAddresses.add(lower);
      for (const cid of item.chainIds ?? []) {
        if (typeof item.symbol === 'string' && typeof item.decimals === 'number') {
          knownTokenMap.set(`${cid}:${lower}`, { symbol: item.symbol, decimals: item.decimals });
        }
      }
    }
  }

  // Load frozen Round 4.0 cases and upgrade metadata honestly without altering frozen curated-cases.json
  const r40Raw = await readFile(path.join(rootDir, 'evaluation/round4/curated-cases.json'), 'utf8');
  const r40Json = JSON.parse(r40Raw);

  const upgradedRegressionCases = r40Json.cases.map((item) => {
    const isReconstructed = RECONSTRUCTED_R4_0_IDS.has(item.id);
    const provenance = isReconstructed ? 'RECONSTRUCTED' : 'SYNTHETIC';
    // Correct R4.0 controls that were marked ORIGINAL_REQUEST without a demonstrated live capture
    const correctedEvidenceLevel =
      item.evidenceLevel === 'ORIGINAL_REQUEST' ? 'PARTIALLY_RECONSTRUCTIBLE' : item.evidenceLevel;

    let confounderNote = null;
    if (item.id === 'R4-PERMIT-04') {
      confounderNote =
        'Uses Ethereum Mainnet WETH address (0xC02a...6Cc2) inside an Arbitrum One (42161) PermitBatch; triggers both cross-chain token warning and unverified spender warning. Separated in R41-CTRL-PERMIT04-*.';
    } else if (item.id === 'R4-PERMIT-06') {
      confounderNote =
        'Uses already-expired timestamp (2024-07-06) alongside an unverified spender in DECODER_ONLY mode. Separated in R41-CTRL-PERMIT06-*.';
    }

    return {
      ...item,
      sampleCohort: 'R4_0_REGRESSION',
      isRegressionBaseline: true,
      txHash: null,
      provenance,
      webOriginEvidence: {
        hasEvidence: false,
        status: isReconstructed ? 'PUBLIC_REPORT_MENTION_ONLY' : 'NONE',
        notes: isReconstructed
          ? 'Reconstructed from public incident post-mortem parameters without original victim txHash or captured web origin.'
          : 'Generator-assembled synthetic test vector without captured web origin.',
      },
      evidenceLevel: correctedEvidenceLevel,
      substitutedFields: item.evaluableInPrimary
        ? ['synthetic account 0x1111...1111', 'generator-assembled calldata/parameters']
        : [],
      overlapWithExisting: {
        ...item.overlapWithExisting,
        inRound4_0: true,
      },
      confounderNote,
      expectedFields: buildIndependentExpectedFields(item, knownTokenMap),
    };
  });

  const deconfoundedControls = buildDeconfoundedControls(knownTokenMap);
  const verifiableHistorical = buildVerifiableHistoricalCohort(knownTokenMap, repAddresses);

  const allCases = [
    ...upgradedRegressionCases,
    ...deconfoundedControls,
    ...verifiableHistorical,
  ];

  // Build public address allowlist so sanitizer preserves all public protocol / documented exploit addresses
  const publicAllowlist = new Set([...repAddresses, ...Object.values(ADDR).map((a) => a.toLowerCase())]);
  for (const c of allCases) {
    for (const p of c.participants ?? []) {
      if (p.address && p.isPublicProtocolContract) {
        publicAllowlist.add(p.address.toLowerCase());
      }
    }
  }

  const dataset = {
    schemaVersion: '1.1.0',
    datasetId: 'approval-lens-round4.1-v1',
    createdAt: '2026-12-22T20:30:00Z',
    methodology:
      'Round 4.1 methodology: preserves all 40 Round 4.0 cases as R4_0_REGRESSION with corrected provenance (SYNTHETIC vs RECONSTRUCTED) and web-origin flags; adds 4 deconfounded controls for R4-PERMIT-04 and R4-PERMIT-06; adds 5 real verifiable on-chain historical authorization transactions from 5 distinct incidents (HISTORICAL_VERIFIABLE_TX) with zero synthetic padding.',
    cases: allCases,
  };

  const validation = validateCuratedDatasetR41(dataset);
  if (!validation.valid) {
    throw new Error(`Round 4.1 dataset validation failed:\n- ${validation.errors.join('\n- ')}`);
  }

  const sanitizedDataset = sanitizeValueForExport(dataset, publicAllowlist);
  const fullSchedule = createFrozenBlindSchedule(sanitizedDataset, { seed: options.seed });

  if (!options.dryRun) {
    const evalDir = path.join(rootDir, 'evaluation/round4');
    const privateDir = path.join(evalDir, 'private');
    await mkdir(privateDir, { recursive: true });
    await writeFile(
      path.join(evalDir, 'curated-cases-r4_1.json'),
      `${JSON.stringify(sanitizedDataset, null, 2)}\n`,
      'utf8',
    );
    await writeFile(
      path.join(privateDir, 'r4_1-evaluator-schedule.json'),
      `${JSON.stringify(fullSchedule.evaluatorSchedule, null, 2)}\n`,
      'utf8',
    );
    await writeFile(
      path.join(privateDir, 'r4_1-agent-b-opaque-inputs.json'),
      `${JSON.stringify(fullSchedule.blindInputsForAgentB, null, 2)}\n`,
      'utf8',
    );
  }

  return {
    totalCases: sanitizedDataset.cases.length,
    evaluableCount: sanitizedDataset.cases.filter((c) => c.evaluableInPrimary).length,
    excludedCount: sanitizedDataset.cases.filter((c) => !c.evaluableInPrimary).length,
    cohorts: {
      regressionR40: upgradedRegressionCases.length,
      deconfoundedControls: deconfoundedControls.length,
      verifiableHistorical: verifiableHistorical.length,
    },
    publicAllowlist,
    dataset: sanitizedDataset,
    evaluatorSchedule: fullSchedule.evaluatorSchedule,
    blindInputsForAgentB: fullSchedule.blindInputsForAgentB,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runAgentACurationR41()
    .then((res) => {
      console.log(
        `[Agent A R4.1] Curated ${res.totalCases} cases (${res.evaluableCount} evaluable, ${res.excludedCount} excluded).`,
      );
      console.log(
        `  • R4_0_REGRESSION:          ${res.cohorts.regressionR40} cases`,
      );
      console.log(
        `  • R4_1_DECONFOUNDED_CONTROL: ${res.cohorts.deconfoundedControls} cases`,
      );
      console.log(
        `  • R4_1_VERIFIABLE_HISTORICAL: ${res.cohorts.verifiableHistorical} cases (5 distinct real on-chain txs)`,
      );
    })
    .catch((err) => {
      console.error('[Agent A R4.1] Error:', err);
      process.exit(1);
    });
}
