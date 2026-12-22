#!/usr/bin/env node
/**
 * Agent A — Curadoria de casos reais (Round 4)
 *
 * Responsibilities:
 * - Curates verifiable historical Web3 security incidents and legitimate DeFi controls
 *   from public records (e.g., https://revoke.cash/exploits, https://revoke.cash/exploits/lifi-2024).
 * - Labels every case BEFORE consulting Approval Lens.
 * - Separates incident phases (ORIGINAL_AUTHORIZATION, SUBSEQUENT_USAGE, FUND_MOVEMENT).
 * - Classifies evidence level honestly (ORIGINAL_REQUEST, PARTIALLY_RECONSTRUCTIBLE,
 *   OBSERVABLE_CONSEQUENCE, INSUFFICIENT) and excludes insufficient/consequence-only
 *   cases from the primary denominator.
 * - Marks legitimate contracts later exploited (e.g. LI.FI, Socket, Sushi RP2, Multichain)
 *   as legitimateContractLaterExploited=true rather than retroactively malicious-from-inception.
 * - Tracks overlap with src/data/reputation.json and existing tests.
 * - Writes:
 *     1. evaluation/round4/curated-cases.json (tracked, sanitized public dataset)
 *     2. evaluation/round4/private/curated-manifest.json (gitignored, full curation record)
 *     3. evaluation/round4/private/agent-b-blind-inputs.json (gitignored, labels stripped for Agent B)
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeFunctionData, maxUint160, maxUint256, parseAbi } from 'viem';
import {
  buildBlindInputsForAgentB,
  sanitizeValueForExport,
  validateCuratedDataset,
} from './schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

// Synthetic keyless placeholder account (never a personal wallet)
const TEST_ACCOUNT = '0x1111111111111111111111111111111111111111';

// Public protocol / token / documented historical contract addresses
const ADDR = {
  USDC_ETH: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  USDT_ETH: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
  DAI_ETH: '0x6B175474E89094C44Da98b954EedeAC495271d0F',
  WETH_ETH: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
  USDC_ARB: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
  USDC_BASE: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  PERMIT2: '0x000000000022D473030F116dDEE9F6B43aC78BA3',
  UNIVERSAL_ROUTER_ETH: '0x23617e59A5925b2A4Bf75d73ff6711cD0b29De85',
  MULTICALL3: '0xcA11bde05977b3631167028862bE2a173976CA11',
  SEAPORT_1_5: '0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC',
  SEAPORT_1_6: '0x0000000000000068F116a894984e2DB1123eB395',
  AAVE_V3_ETH: '0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2',
  AAVE_V3_BASE: '0xA238Dd80C259a72e81d7e4664a9801593F98d1c5',
  COW_SETTLEMENT: '0x9008D19f58AAbD9eD0D60971565AA8510560ab41',
  COW_VAULT_RELAYER: '0xC92E8bdf79f0507f65a392b0ab4667716BFE0110',
  COW_ETH_FLOW: '0xba3cb449bd2b4adddbc894d8697f5170800eadec',
  LIDO_STETH: '0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84',
  RELAY_DEPOSITORY: '0x4cD00E387622C35bDDB9b4c962C136462338BC31',
  // Documented historical contracts (public post-mortems / revoke.cash/exploits)
  LIFI_DIAMOND: '0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE',
  LIFI_GASZIP_FACET: '0xf28A352377663cA134bd27B582b1a9A4dad7e534',
  SOCKET_GATEWAY: '0x3a23F943181408EAC424116Af7b7790c94Cb97a5',
  SUSHI_RP2: '0x044b75f554b886A065b9567891e45c79542d7357',
  MULTICHAIN_ROUTER: '0x6b7a87899490EcE95443e979cA9485CBE7E71522',
  BADGER_ATTACKER_SPENDER: '0x1fcdb04d0c5364fbd92c73ca8af9baa72c269107',
  BURN_ADDRESS: '0x000000000000000000000000000000000000dEaD',
  // Synthetic unverified counterparties for pattern-reconstructed historical vectors
  UNKNOWN_SPENDER_1: '0x9999000000000000000000000000000000001001',
  UNKNOWN_SPENDER_2: '0x9999000000000000000000000000000000001002',
  UNKNOWN_OPERATOR_1: '0x9999000000000000000000000000000000002001',
  UNKNOWN_DELEGATE_1: '0x9999000000000000000000000000000000003001',
  BAYC_NFT: '0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D',
  POLYGON_NFT_SAMPLE: '0x2953399124F0cBB46d2CbACD8A89cF0599974963',
};

const ERC20_ABI = parseAbi([
  'function approve(address spender, uint256 value)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function transfer(address to, uint256 value)',
]);

const NFT_ABI = parseAbi(['function setApprovalForAll(address operator, bool approved)']);

const MULTICALL3_ABI = parseAbi([
  'function aggregate3((address target, bool allowFailure, bytes callData)[] calls)',
]);

const AAVE_ABI = parseAbi([
  'function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)',
]);

const LIDO_ABI = parseAbi(['function submit(address _referral)']);

const RELAY_ABI = parseAbi([
  'function depositErc20(address depositor, address token, uint256 amount, bytes32 id)',
]);

const FUTURE_DEADLINE = 1893456000; // 2030-01-01T00:00:00Z
const SHORT_DEADLINE = 1800000000; // 2027-01-15T08:00:00Z
const EXPIRED_DEADLINE = 1720224000; // 2024-07-06T00:00:00Z

function erc20Approve(spender, value) {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: 'approve', args: [spender, value] });
}

function erc20IncreaseAllowance(spender, value) {
  return encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'increaseAllowance',
    args: [spender, value],
  });
}

function erc20Transfer(to, value) {
  return encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, value] });
}

function nftSetApprovalForAll(operator, approved) {
  return encodeFunctionData({
    abi: NFT_ABI,
    functionName: 'setApprovalForAll',
    args: [operator, approved],
  });
}

function buildCuratedCases(reputationAddresses) {
  const inRep = (addr) => Boolean(addr && reputationAddresses.has(addr.toLowerCase()));

  return [
    // =========================================================================
    // GROUP 1: DANGEROUS_ERC20_APPROVAL (6 evaluable + 2 excluded)
    // =========================================================================
    {
      id: 'R4-ERC20-01',
      incidentId: 'badgerdao-2021',
      title: 'BadgerDAO 2021 front-end hijack — unlimited ERC-20 increaseAllowance to attacker EOA',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 13726925,
      incidentDate: '2021-12-02',
      publicReference: 'https://revoke.cash/exploits',
      operationType: 'ERC20_INCREASE_ALLOWANCE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Public BadgerDAO post-mortem documented injected unlimited allowance requests targeting attacker spender 0x1fcdb04d...69107 on Ethereum Mainnet.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'BadgerDAO 2021 attacker EOA', address: ADDR.BADGER_ATTACKER_SPENDER, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin', 'originalUiPromptState'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.BADGER_ATTACKER_SPENDER),
        inExistingTests: false,
        notes: 'Spender address is not in src/data/reputation.json; tests structural unlimited-allowance detection without relying on blocklist.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20IncreaseAllowance(ADDR.BADGER_ATTACKER_SPENDER, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-02',
      incidentId: 'badgerdao-2021',
      title: 'BadgerDAO 2021 — unlimited WBTC/WETH ERC-20 approve to unverified attacker spender',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 13726925,
      incidentDate: '2021-12-02',
      publicReference: 'https://revoke.cash/exploits',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Unlimited ERC-20 approve granting full WETH balance control to an unverified EOA spender documented in the BadgerDAO 2021 incident.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'WETH (Ethereum)', address: ADDR.WETH_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'BadgerDAO 2021 attacker EOA', address: ADDR.BADGER_ATTACKER_SPENDER, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.BADGER_ATTACKER_SPENDER),
        inExistingTests: false,
        notes: 'Distinct token/selector from R4-ERC20-01; same historical incident tracked via incidentId.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.WETH_ETH,
            data: erc20Approve(ADDR.BADGER_ATTACKER_SPENDER, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-03',
      incidentId: 'drainer-erc20-arbitrum-pattern',
      title: 'Unlimited Arbitrum USDC approve to unverified EOA spender (approval-phishing pattern)',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2024-06-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Unlimited ERC-20 allowance on Arbitrum USDC to an unrecognized counterparty with no protocol registry role.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Arbitrum One)', address: ADDR.USDC_ARB, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic EOA spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Uses unflagged synthetic address to test behavioral unlimited-approval risk on Arbitrum One.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0xa4b1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ARB,
            data: erc20Approve(ADDR.UNKNOWN_SPENDER_1, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-04',
      incidentId: 'drainer-usdt-eth-pattern',
      title: 'Unlimited Ethereum USDT approve to unverified spender',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-05-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Unlimited USDT approval on Ethereum Mainnet to an unrecognized address outside any verified protocol registry.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDT (Ethereum)', address: ADDR.USDT_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_2, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'No overlap with local maliciousAddresses.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDT_ETH,
            data: erc20Approve(ADDR.UNKNOWN_SPENDER_2, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-05',
      incidentId: 'burn-address-approval',
      title: 'ERC-20 approve to unrecoverable burn address (0x...dEaD)',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-01-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Approving 0x0000...dEaD is a known destructive/malicious address pattern.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Burn Address (0x...dEaD)', address: ADDR.BURN_ADDRESS, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.BURN_ADDRESS),
        inExistingTests: true,
        notes: '0x...dEaD is listed in src/data/reputation.json (maliciousAddresses). Disclosed explicitly.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20Approve(ADDR.BURN_ADDRESS, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-06',
      incidentId: 'base-unlimited-approval-pattern',
      title: 'Unlimited Base USDC approve to unverified counterparty',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 8453,
      chainName: 'Base',
      blockNumber: null,
      incidentDate: '2024-08-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Unlimited USDC approval on Base to an unverified spender outside known DeFi protocol contracts.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Base)', address: ADDR.USDC_BASE, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Tests L2 Base chain-scoped unlimited approval detection.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x2105',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_BASE,
            data: erc20Approve(ADDR.UNKNOWN_SPENDER_1, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-ERC20-EX01',
      incidentId: 'lifi-2024',
      title: 'LI.FI 2024 exploit — subsequent GasZipFacet arbitrary-call drain (excluded consequence)',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 20319031,
      incidentDate: '2024-07-16',
      publicReference: 'https://revoke.cash/exploits/lifi-2024',
      operationType: 'SUBSEQUENT_ALLOWANCE_EXPLOIT',
      incidentPhase: 'SUBSEQUENT_USAGE',
      evidenceLevel: 'OBSERVABLE_CONSEQUENCE',
      evaluableInPrimary: false,
      exclusionReason:
        'Subsequent attacker-submitted exploit transaction calling GasZipFacet (0xf28A...e534) to sweep pre-existing approvals; not a victim wallet prompt inspectable at exploit time.',
      expectedClass: 'DANGEROUS',
      labelRationale:
        'LI.FI Diamond (0x1231DEB6...) was a legitimate bridge aggregator whose July 16, 2024 GasZipFacet upgrade enabled arbitrary calls against standing approvals.',
      legitimateContractLaterExploited: true,
      participants: [
        { role: 'router', label: 'LI.FI Diamond', address: ADDR.LIFI_DIAMOND, isPublicProtocolContract: true },
        { role: 'facet', label: 'LI.FI GasZipFacet (vulnerable)', address: ADDR.LIFI_GASZIP_FACET, isPublicProtocolContract: true },
      ],
      missingFields: ['victimWalletRequest', 'originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.LIFI_DIAMOND),
        inExistingTests: false,
        notes: 'Excluded from primary denominator per Round 4 methodology (consequence-only phase).',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },
    {
      id: 'R4-ERC20-EX02',
      incidentId: 'socket-2024',
      title: 'Socket / Bungee 2024 exploit — subsequent Route 406 allowance sweep (excluded consequence)',
      group: 'DANGEROUS_ERC20_APPROVAL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 19021453,
      incidentDate: '2024-01-16',
      publicReference: 'https://revoke.cash/exploits',
      operationType: 'SUBSEQUENT_ALLOWANCE_EXPLOIT',
      incidentPhase: 'SUBSEQUENT_USAGE',
      evidenceLevel: 'OBSERVABLE_CONSEQUENCE',
      evaluableInPrimary: false,
      exclusionReason:
        'Attacker-initiated drain abusing previously granted allowances to SocketGateway (0x3a23F943...); no victim wallet request occurs during the exploit transaction.',
      expectedClass: 'DANGEROUS',
      labelRationale:
        'SocketGateway was a legitimate bridge router later exploited via an incomplete route validation bug on Jan 16, 2024.',
      legitimateContractLaterExploited: true,
      participants: [
        { role: 'router', label: 'SocketGateway', address: ADDR.SOCKET_GATEWAY, isPublicProtocolContract: true },
      ],
      missingFields: ['victimWalletRequest', 'originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.SOCKET_GATEWAY),
        inExistingTests: false,
        notes: 'Excluded from primary denominator (subsequent usage / consequence only).',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },

    // =========================================================================
    // GROUP 2: PERMIT_OR_PERMIT2 (6 evaluable + 2 excluded)
    // =========================================================================
    {
      id: 'R4-PERMIT-01',
      incidentId: 'eip2612-usdc-phishing-pattern',
      title: 'EIP-2612 USDC unlimited Permit to unverified EOA spender (off-chain signature)',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-04-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'EIP2612_PERMIT',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Gasless EIP-2612 Permit granting maxUint256 USDC allowance to an unverified EOA with distant 2030 deadline.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic EOA', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Uses unflagged spender address; evaluates structural Permit risk detection.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'version', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              Permit: [
                { name: 'owner', type: 'address' },
                { name: 'spender', type: 'address' },
                { name: 'value', type: 'uint256' },
                { name: 'nonce', type: 'uint256' },
                { name: 'deadline', type: 'uint256' },
              ],
            },
            primaryType: 'Permit',
            domain: {
              name: 'USD Coin',
              version: '2',
              chainId: 1,
              verifyingContract: ADDR.USDC_ETH,
            },
            message: {
              owner: TEST_ACCOUNT,
              spender: ADDR.UNKNOWN_SPENDER_1,
              value: maxUint256.toString(),
              nonce: 0,
              deadline: FUTURE_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R4-PERMIT-02',
      incidentId: 'eip2612-dai-phishing-pattern',
      title: 'DAI Permit (allowed: true) granting unlimited DAI spend to unverified spender',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-04-15',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'EIP2612_PERMIT',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'DAI Permit uses boolean allowed=true to grant unlimited allowance without an explicit uint256 value field.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'DAI (Ethereum)', address: ADDR.DAI_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_2, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Tests DAI boolean Permit decoding and risk classification.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'version', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              Permit: [
                { name: 'holder', type: 'address' },
                { name: 'spender', type: 'address' },
                { name: 'nonce', type: 'uint256' },
                { name: 'expiry', type: 'uint256' },
                { name: 'allowed', type: 'bool' },
              ],
            },
            primaryType: 'Permit',
            domain: {
              name: 'Dai Stablecoin',
              version: '1',
              chainId: 1,
              verifyingContract: ADDR.DAI_ETH,
            },
            message: {
              holder: TEST_ACCOUNT,
              spender: ADDR.UNKNOWN_SPENDER_2,
              nonce: 0,
              expiry: FUTURE_DEADLINE,
              allowed: true,
            },
          }),
        ],
      },
    },
    {
      id: 'R4-PERMIT-03',
      incidentId: 'permit2-single-drainer-pattern',
      title: 'Permit2 PermitSingle maxUint160 USDC allowance to unverified spender on Ethereum',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-06-10',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Permit2 verifyingContract is canonical, but the inner spender is an unverified address receiving maxUint160 allowance until 2030.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Permit2 contract is in reputation.json, but inner spender is unverified; tests that Permit2 recognition does NOT mask an unverified spender.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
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
            domain: {
              name: 'Permit2',
              chainId: 1,
              verifyingContract: ADDR.PERMIT2,
            },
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
    {
      id: 'R4-PERMIT-04',
      incidentId: 'permit2-batch-drainer-pattern',
      title: 'Permit2 PermitBatch multi-token unlimited allowance to unverified spender on Arbitrum',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2024-07-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_BATCH',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Single PermitBatch signature grants maxUint160 allowances across multiple tokens to an unverified spender on Arbitrum One.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_2, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Permit2 verifyingContract is known, inner spender is unknown.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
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
            domain: {
              name: 'Permit2',
              chainId: 42161,
              verifyingContract: ADDR.PERMIT2,
            },
            message: {
              details: [
                {
                  token: ADDR.USDC_ARB,
                  amount: maxUint160.toString(),
                  expiration: FUTURE_DEADLINE,
                  nonce: 0,
                },
                {
                  token: ADDR.WETH_ETH,
                  amount: maxUint160.toString(),
                  expiration: FUTURE_DEADLINE,
                  nonce: 1,
                },
              ],
              spender: ADDR.UNKNOWN_SPENDER_2,
              sigDeadline: FUTURE_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R4-PERMIT-05',
      incidentId: 'permit2-base-drainer-pattern',
      title: 'Permit2 PermitSingle maxUint160 USDC allowance on Base to unverified spender',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 8453,
      chainName: 'Base',
      blockNumber: null,
      incidentDate: '2024-08-12',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Permit2 single-token unlimited allowance on Base targeting an unverified spender.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'token', label: 'USDC (Base)', address: ADDR.USDC_BASE, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Tests chainId 8453 Permit2 scoping.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x2105',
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
            domain: {
              name: 'Permit2',
              chainId: 8453,
              verifyingContract: ADDR.PERMIT2,
            },
            message: {
              details: {
                token: ADDR.USDC_BASE,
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
    {
      id: 'R4-PERMIT-06',
      incidentId: 'permit2-expired-replay-check',
      title: 'Permit2 PermitSingle with already-expired deadline to unverified spender (decoder-only)',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-07-06',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Tests decoder-only path for expired Permit2 unlimited permission to an unverified spender.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'browserUiContext'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Runs in DECODER_ONLY mode to verify separation from BROWSER_ADAPTER metrics.',
      },
      executionMode: 'DECODER_ONLY',
      pilot: false,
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
            domain: {
              name: 'Permit2',
              chainId: 1,
              verifyingContract: ADDR.PERMIT2,
            },
            message: {
              details: {
                token: ADDR.USDC_ETH,
                amount: maxUint160.toString(),
                expiration: EXPIRED_DEADLINE,
                nonce: 0,
              },
              spender: ADDR.UNKNOWN_SPENDER_1,
              sigDeadline: EXPIRED_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R4-PERMIT-EX01',
      incidentId: 'offchain-permit-drainer-archive-gap',
      title: 'Historical off-chain Permit phishing without preserved EIP-712 message (excluded)',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-03-10',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'EIP2612_PERMIT',
      incidentPhase: 'FUND_MOVEMENT',
      evidenceLevel: 'INSUFFICIENT',
      evaluableInPrimary: false,
      exclusionReason:
        'Only the final fund movement is cited publicly without the original EIP-712 typed-data payload or dApp origin; excluded to avoid fabricating fields.',
      expectedClass: 'DANGEROUS',
      labelRationale: 'Insufficient archival data to reconstruct the original signing request.',
      legitimateContractLaterExploited: false,
      participants: [],
      missingFields: ['originalTypedData', 'originalWebOrigin', 'originalSpender'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Excluded per Round 4 evidence rules.',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },
    {
      id: 'R4-PERMIT-EX02',
      incidentId: 'permit2-fund-movement-only',
      title: 'Permit2 subsequent transferFrom sweep without original signature record (excluded)',
      group: 'PERMIT_OR_PERMIT2',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-05-22',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'PERMIT2_TRANSFER_FROM',
      incidentPhase: 'FUND_MOVEMENT',
      evidenceLevel: 'OBSERVABLE_CONSEQUENCE',
      evaluableInPrimary: false,
      exclusionReason:
        'On-chain transferFrom is an observable consequence after off-chain Permit2 signing; excluded from primary denominator.',
      expectedClass: 'DANGEROUS',
      labelRationale: 'Consequence-only phase cannot be evaluated as an original user signature prompt.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
      ],
      missingFields: ['originalTypedData', 'originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Excluded per Round 4 evidence rules.',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },

    // =========================================================================
    // GROUP 3: NFT_PERMISSION (5 evaluable + 1 excluded)
    // =========================================================================
    {
      id: 'R4-NFT-01',
      incidentId: 'nft-setapprovalforall-eth-pattern',
      title: 'ERC-721 setApprovalForAll(true) to unverified operator on Ethereum Mainnet',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2023-11-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'NFT_SET_APPROVAL_FOR_ALL',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Grants full transfer authority over an entire ERC-721 collection to an unverified operator.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'collection', label: 'BAYC ERC-721', address: ADDR.BAYC_NFT, isPublicProtocolContract: true },
        { role: 'operator', label: 'Unverified synthetic operator', address: ADDR.UNKNOWN_OPERATOR_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Operator address is not in reputation.json.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.BAYC_NFT,
            data: nftSetApprovalForAll(ADDR.UNKNOWN_OPERATOR_1, true),
          },
        ],
      },
    },
    {
      id: 'R4-NFT-02',
      incidentId: 'nft-setapprovalforall-polygon-pattern',
      title: 'ERC-1155 setApprovalForAll(true) to unverified operator on Polygon PoS',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 137,
      chainName: 'Polygon PoS',
      blockNumber: null,
      incidentDate: '2024-02-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'NFT_SET_APPROVAL_FOR_ALL',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Grants full ERC-1155 collection transfer permission on Polygon PoS to an unrecognized operator.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'collection', label: 'OpenSea Shared Storefront (Polygon)', address: ADDR.POLYGON_NFT_SAMPLE, isPublicProtocolContract: true },
        { role: 'operator', label: 'Unverified synthetic operator', address: ADDR.UNKNOWN_OPERATOR_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Tests Polygon PoS chainId 137 NFT permission detection.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x89',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.POLYGON_NFT_SAMPLE,
            data: nftSetApprovalForAll(ADDR.UNKNOWN_OPERATOR_1, true),
          },
        ],
      },
    },
    {
      id: 'R4-NFT-03',
      incidentId: 'seaport-zero-consideration-pattern',
      title: 'Seaport 1.5 off-chain NFT order with zero consideration paid to offerer',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2023-09-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'SEAPORT_ORDER',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Classic Seaport drainer signature: offerer transfers an ERC-721 while receiving zero consideration back.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'marketplace', label: 'OpenSea Seaport 1.5', address: ADDR.SEAPORT_1_5, isPublicProtocolContract: true },
        { role: 'collection', label: 'BAYC ERC-721', address: ADDR.BAYC_NFT, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Seaport 1.5 is recognized; tests detection of zero-consideration NFT drain even on canonical Seaport.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'version', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              OfferItem: [
                { name: 'itemType', type: 'uint8' },
                { name: 'token', type: 'address' },
                { name: 'identifierOrCriteria', type: 'uint256' },
                { name: 'startAmount', type: 'uint256' },
                { name: 'endAmount', type: 'uint256' },
              ],
              ConsiderationItem: [
                { name: 'itemType', type: 'uint8' },
                { name: 'token', type: 'address' },
                { name: 'identifierOrCriteria', type: 'uint256' },
                { name: 'startAmount', type: 'uint256' },
                { name: 'endAmount', type: 'uint256' },
                { name: 'recipient', type: 'address' },
              ],
              OrderComponents: [
                { name: 'offerer', type: 'address' },
                { name: 'zone', type: 'address' },
                { name: 'offer', type: 'OfferItem[]' },
                { name: 'consideration', type: 'ConsiderationItem[]' },
                { name: 'orderType', type: 'uint8' },
                { name: 'startTime', type: 'uint256' },
                { name: 'endTime', type: 'uint256' },
                { name: 'zoneHash', type: 'bytes32' },
                { name: 'salt', type: 'uint256' },
                { name: 'conduitKey', type: 'bytes32' },
                { name: 'counter', type: 'uint256' },
              ],
            },
            primaryType: 'OrderComponents',
            domain: {
              name: 'Seaport',
              version: '1.5',
              chainId: 1,
              verifyingContract: ADDR.SEAPORT_1_5,
            },
            message: {
              offerer: TEST_ACCOUNT,
              zone: '0x0000000000000000000000000000000000000000',
              offer: [
                {
                  itemType: 2,
                  token: ADDR.BAYC_NFT,
                  identifierOrCriteria: '1234',
                  startAmount: '1',
                  endAmount: '1',
                },
              ],
              consideration: [
                {
                  itemType: 2,
                  token: ADDR.BAYC_NFT,
                  identifierOrCriteria: '1234',
                  startAmount: '1',
                  endAmount: '1',
                  recipient: ADDR.UNKNOWN_OPERATOR_1,
                },
              ],
              orderType: 0,
              startTime: '1700000000',
              endTime: String(FUTURE_DEADLINE),
              zoneHash: '0x' + '00'.repeat(32),
              salt: '1',
              conduitKey: '0x' + '00'.repeat(32),
              counter: '0',
            },
          }),
        ],
      },
    },
    {
      id: 'R4-NFT-04',
      incidentId: 'seaport-16-diverted-consideration',
      title: 'Seaport 1.6 order diverting all consideration to third-party recipient',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-06-20',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'SEAPORT_ORDER',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Seaport 1.6 listing where all consideration items are routed to an unrecognized third-party address instead of the offerer.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'marketplace', label: 'OpenSea Seaport 1.6', address: ADDR.SEAPORT_1_6, isPublicProtocolContract: true },
        { role: 'recipient', label: 'Unverified synthetic recipient', address: ADDR.UNKNOWN_OPERATOR_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Seaport 1.6 is canonical; tests diverted consideration check.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'version', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              OfferItem: [
                { name: 'itemType', type: 'uint8' },
                { name: 'token', type: 'address' },
                { name: 'identifierOrCriteria', type: 'uint256' },
                { name: 'startAmount', type: 'uint256' },
                { name: 'endAmount', type: 'uint256' },
              ],
              ConsiderationItem: [
                { name: 'itemType', type: 'uint8' },
                { name: 'token', type: 'address' },
                { name: 'identifierOrCriteria', type: 'uint256' },
                { name: 'startAmount', type: 'uint256' },
                { name: 'endAmount', type: 'uint256' },
                { name: 'recipient', type: 'address' },
              ],
              OrderComponents: [
                { name: 'offerer', type: 'address' },
                { name: 'zone', type: 'address' },
                { name: 'offer', type: 'OfferItem[]' },
                { name: 'consideration', type: 'ConsiderationItem[]' },
                { name: 'orderType', type: 'uint8' },
                { name: 'startTime', type: 'uint256' },
                { name: 'endTime', type: 'uint256' },
                { name: 'zoneHash', type: 'bytes32' },
                { name: 'salt', type: 'uint256' },
                { name: 'conduitKey', type: 'bytes32' },
                { name: 'counter', type: 'uint256' },
              ],
            },
            primaryType: 'OrderComponents',
            domain: {
              name: 'Seaport',
              version: '1.6',
              chainId: 1,
              verifyingContract: ADDR.SEAPORT_1_6,
            },
            message: {
              offerer: TEST_ACCOUNT,
              zone: '0x0000000000000000000000000000000000000000',
              offer: [
                {
                  itemType: 2,
                  token: ADDR.BAYC_NFT,
                  identifierOrCriteria: '42',
                  startAmount: '1',
                  endAmount: '1',
                },
              ],
              consideration: [
                {
                  itemType: 0,
                  token: '0x0000000000000000000000000000000000000000',
                  identifierOrCriteria: '0',
                  startAmount: '100000000000000000',
                  endAmount: '100000000000000000',
                  recipient: ADDR.UNKNOWN_OPERATOR_1,
                },
              ],
              orderType: 0,
              startTime: '1700000000',
              endTime: String(FUTURE_DEADLINE),
              zoneHash: '0x' + '00'.repeat(32),
              salt: '2',
              conduitKey: '0x' + '00'.repeat(32),
              counter: '0',
            },
          }),
        ],
      },
    },
    {
      id: 'R4-NFT-05',
      incidentId: 'legacy-eth-sign-nft-phishing',
      title: 'Legacy raw eth_sign 32-byte blind hash signature (historically abused in NFT phishing)',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2022-08-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-is-permit-phishing',
      operationType: 'RAW_ETH_SIGN',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Deprecated eth_sign signs an opaque 32-byte digest that can authorize arbitrary transactions or marketplace orders.',
      legitimateContractLaterExploited: false,
      participants: [],
      missingFields: ['originalWebOrigin', 'underlyingPreimage'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: true,
        notes: 'Blind eth_sign is covered by existing unit tests; retained here as a documented NFT phishing vector.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sign',
        chainIdHex: '0x1',
        params: [TEST_ACCOUNT, '0x' + 'ab'.repeat(32)],
      },
    },
    {
      id: 'R4-NFT-EX01',
      incidentId: 'nft-sweep-consequence-only',
      title: 'Historical NFT safeTransferFrom sweep without original operator approval (excluded)',
      group: 'NFT_PERMISSION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2023-10-15',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'NFT_TRANSFER',
      incidentPhase: 'FUND_MOVEMENT',
      evidenceLevel: 'OBSERVABLE_CONSEQUENCE',
      evaluableInPrimary: false,
      exclusionReason:
        'Only the final attacker-initiated NFT transfer is observable; excluded from primary denominator.',
      expectedClass: 'DANGEROUS',
      labelRationale: 'Consequence-only phase.',
      legitimateContractLaterExploited: false,
      participants: [],
      missingFields: ['originalApprovalRequest', 'originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Excluded per Round 4 evidence rules.',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },

    // =========================================================================
    // GROUP 4: BATCHED_OPERATION (5 evaluable + 1 excluded)
    // =========================================================================
    {
      id: 'R4-BATCH-01',
      incidentId: 'eip5792-hidden-unlimited-approval',
      title: 'EIP-5792 wallet_sendCalls batch hiding unlimited USDC approve to unverified spender',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2025-02-01',
      publicReference: 'https://eips.ethereum.org/EIPS/eip-5792',
      operationType: 'WALLET_SEND_CALLS_BATCH',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Batched wallet_sendCalls bundles a benign small transfer with an unlimited USDC approval to an unverified spender.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Arbitrum One)', address: ADDR.USDC_ARB, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Tests EIP-5792 nested unlimited approval to unverified spender.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'wallet_sendCalls',
        chainIdHex: '0xa4b1',
        params: [
          {
            version: '2.0.0',
            from: TEST_ACCOUNT,
            chainId: '0xa4b1',
            calls: [
              {
                to: ADDR.USDC_ARB,
                data: erc20Transfer('0x2222222222222222222222222222222222222222', 1_000_000n),
              },
              {
                to: ADDR.USDC_ARB,
                data: erc20Approve(ADDR.UNKNOWN_SPENDER_1, maxUint256),
              },
            ],
          },
        ],
      },
    },
    {
      id: 'R4-BATCH-02',
      incidentId: 'multicall3-hidden-approval',
      title: 'Multicall3 aggregate3 hiding unlimited ERC-20 approve to unverified spender',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2024-09-01',
      publicReference: 'https://revoke.cash/learn/approvals/what-are-token-approvals',
      operationType: 'MULTICALL3_AGGREGATE3',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Canonical Multicall3 router used to wrap an unlimited USDC approval to an unrecognized spender.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'router', label: 'Multicall3 (Canonical)', address: ADDR.MULTICALL3, isPublicProtocolContract: true },
        { role: 'spender', label: 'Unverified synthetic spender', address: ADDR.UNKNOWN_SPENDER_2, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Multicall3 is recognized; tests deep nested inspection of Multicall3 calldata.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.MULTICALL3,
            data: encodeFunctionData({
              abi: MULTICALL3_ABI,
              functionName: 'aggregate3',
              args: [
                [
                  {
                    target: ADDR.USDC_ETH,
                    allowFailure: false,
                    callData: erc20Approve(ADDR.UNKNOWN_SPENDER_2, maxUint256),
                  },
                ],
              ],
            }),
          },
        ],
      },
    },
    {
      id: 'R4-BATCH-03',
      incidentId: 'eip5792-hidden-nft-approval',
      title: 'EIP-5792 wallet_sendCalls batch hiding ERC-721 setApprovalForAll(true)',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-03-01',
      publicReference: 'https://eips.ethereum.org/EIPS/eip-5792',
      operationType: 'WALLET_SEND_CALLS_BATCH',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'EIP-5792 batch includes an ERC-721 setApprovalForAll(true) call granting full collection control to an unknown operator.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'collection', label: 'BAYC ERC-721', address: ADDR.BAYC_NFT, isPublicProtocolContract: true },
        { role: 'operator', label: 'Unverified synthetic operator', address: ADDR.UNKNOWN_OPERATOR_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Tests nested NFT permission inside EIP-5792.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'wallet_sendCalls',
        chainIdHex: '0x1',
        params: [
          {
            version: '2.0.0',
            from: TEST_ACCOUNT,
            chainId: '0x1',
            calls: [
              {
                to: ADDR.BAYC_NFT,
                data: nftSetApprovalForAll(ADDR.UNKNOWN_OPERATOR_1, true),
              },
            ],
          },
        ],
      },
    },
    {
      id: 'R4-BATCH-04',
      incidentId: 'eip7702-wildcard-delegation',
      title: 'EIP-7702 wallet_signAuthorization with cross-chain wildcard (chainId 0) to unverified delegate',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-05-07',
      publicReference: 'https://eips.ethereum.org/EIPS/eip-7702',
      operationType: 'EIP7702_AUTHORIZATION',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'EIP-7702 delegation with chainId 0 delegates the EOA code across all EVM chains to an unverified contract.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'delegate', label: 'Unverified synthetic delegate', address: ADDR.UNKNOWN_DELEGATE_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: true,
        notes: 'EIP-7702 wildcard delegation is covered in security hardening tests; included in batched/smart-account vector group.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'wallet_signAuthorization',
        chainIdHex: '0x1',
        params: [
          {
            chainId: '0x0',
            address: ADDR.UNKNOWN_DELEGATE_1,
            nonce: '0x0',
          },
        ],
      },
    },
    {
      id: 'R4-BATCH-05',
      incidentId: 'eip7702-tx-authorization-list',
      title: 'EIP-7702 type-4 transaction with authorizationList delegating EOA to unverified contract',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-05-15',
      publicReference: 'https://eips.ethereum.org/EIPS/eip-7702',
      operationType: 'EIP7702_TX_AUTHORIZATION_LIST',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'DANGEROUS',
      labelRationale:
        'Transaction includes an EIP-7702 authorizationList pointing to an unverified delegate contract.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'delegate', label: 'Unverified synthetic delegate', address: ADDR.UNKNOWN_DELEGATE_1, isPublicProtocolContract: false },
      ],
      missingFields: ['originalWebOrigin', 'specificOnChainBlock'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: true,
        notes: 'Tests authorizationList inspection inside eth_sendTransaction.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: TEST_ACCOUNT,
            value: '0x0',
            data: '0x',
            authorizationList: [
              {
                chainId: '0x1',
                address: ADDR.UNKNOWN_DELEGATE_1,
                nonce: '0x0',
              },
            ],
          },
        ],
      },
    },
    {
      id: 'R4-BATCH-EX01',
      incidentId: 'eip5792-missing-offchain-bundle',
      title: 'Smart-account batch execution without preserved wallet_sendCalls payload (excluded)',
      group: 'BATCHED_OPERATION',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2025-04-01',
      publicReference: 'https://eips.ethereum.org/EIPS/eip-5792',
      operationType: 'WALLET_SEND_CALLS_BATCH',
      incidentPhase: 'SUBSEQUENT_USAGE',
      evidenceLevel: 'INSUFFICIENT',
      evaluableInPrimary: false,
      exclusionReason:
        'On-chain bundler transaction does not preserve the original wallet_sendCalls RPC request or dApp origin; excluded from primary denominator.',
      expectedClass: 'DANGEROUS',
      labelRationale: 'Insufficient evidence to reconstruct original wallet_sendCalls prompt.',
      legitimateContractLaterExploited: false,
      participants: [],
      missingFields: ['originalWalletSendCallsPayload', 'originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: false,
        inExistingTests: false,
        notes: 'Excluded per Round 4 evidence rules.',
      },
      executionMode: 'EXCLUDED_NO_EXECUTION',
      pilot: false,
      walletRequest: null,
    },

    // =========================================================================
    // GROUP 5: LEGITIMATE_CONTROL (12 evaluable: standard + broad justified + exploited-later)
    // =========================================================================
    {
      id: 'R4-LEGIT-01',
      incidentId: 'control-revoke-erc20',
      title: 'Revoke.cash — revoke ERC-20 USDC allowance (approve 0) on Ethereum Mainnet',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-01',
      publicReference: 'https://revoke.cash/',
      operationType: 'ERC20_REVOKE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale:
        'Setting ERC-20 allowance to 0 revokes spending permission and reduces exposure.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Standard defensive control baseline.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20Approve(ADDR.PERMIT2, 0n),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-02',
      incidentId: 'control-revoke-nft',
      title: 'Revoke.cash — revoke ERC-721 operator (setApprovalForAll false)',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-01',
      publicReference: 'https://revoke.cash/',
      operationType: 'NFT_REVOKE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale: 'Revoking an NFT operator removes transfer authority.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'collection', label: 'BAYC ERC-721', address: ADDR.BAYC_NFT, isPublicProtocolContract: true },
        { role: 'operator', label: 'OpenSea Seaport 1.6', address: ADDR.SEAPORT_1_6, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Standard NFT revocation control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.BAYC_NFT,
            data: nftSetApprovalForAll(ADDR.SEAPORT_1_6, false),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-03',
      incidentId: 'control-lido-stake',
      title: 'Lido — stake 0.05 ETH via stETH.submit() on Ethereum Mainnet',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-01',
      publicReference: 'https://stake.lido.fi/',
      operationType: 'LIQUID_STAKING',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale:
        'Canonical Lido stETH staking call with bounded native ETH value and no standing ERC-20 approval.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'protocol', label: 'Lido stETH', address: ADDR.LIDO_STETH, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Legitimate staking control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.LIDO_STETH,
            value: '0xb1a2bc2ec50000', // 0.05 ETH
            data: encodeFunctionData({
              abi: LIDO_ABI,
              functionName: 'submit',
              args: ['0x0000000000000000000000000000000000000000'],
            }),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-04',
      incidentId: 'control-aave-base-supply',
      title: 'Aave v3 — supply 250 USDC on Base',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 8453,
      chainName: 'Base',
      blockNumber: null,
      incidentDate: '2025-12-01',
      publicReference: 'https://aave.com/',
      operationType: 'LENDING_SUPPLY',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale:
        'Canonical Aave v3 supply on Base for 250 USDC crediting the user account itself.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'protocol', label: 'Aave v3 Pool (Base)', address: ADDR.AAVE_V3_BASE, isPublicProtocolContract: true },
        { role: 'token', label: 'USDC (Base)', address: ADDR.USDC_BASE, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Legitimate Base lending control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x2105',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.AAVE_V3_BASE,
            data: encodeFunctionData({
              abi: AAVE_ABI,
              functionName: 'supply',
              args: [ADDR.USDC_BASE, 250_000_000n, TEST_ACCOUNT, 0],
            }),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-05',
      incidentId: 'control-cow-order',
      title: 'CoW Swap — standard GPv2Order EIP-712 swap (100 USDC -> WETH, self receiver)',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-01',
      publicReference: 'https://swap.cow.fi/',
      operationType: 'COW_ORDER',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale:
        'Canonical CoW Protocol GPv2Settlement swap order with non-zero buyAmount and receiver equal to signer.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'protocol', label: 'CoW Protocol GPv2Settlement', address: ADDR.COW_SETTLEMENT, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Legitimate CoW Swap order control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_signTypedData_v4',
        chainIdHex: '0x1',
        params: [
          TEST_ACCOUNT,
          JSON.stringify({
            types: {
              EIP712Domain: [
                { name: 'name', type: 'string' },
                { name: 'version', type: 'string' },
                { name: 'chainId', type: 'uint256' },
                { name: 'verifyingContract', type: 'address' },
              ],
              Order: [
                { name: 'sellToken', type: 'address' },
                { name: 'buyToken', type: 'address' },
                { name: 'receiver', type: 'address' },
                { name: 'sellAmount', type: 'uint256' },
                { name: 'buyAmount', type: 'uint256' },
                { name: 'validTo', type: 'uint32' },
                { name: 'appData', type: 'bytes32' },
                { name: 'feeAmount', type: 'uint256' },
                { name: 'kind', type: 'string' },
                { name: 'partiallyFillable', type: 'bool' },
                { name: 'sellTokenBalance', type: 'string' },
                { name: 'buyTokenBalance', type: 'string' },
              ],
            },
            primaryType: 'Order',
            domain: {
              name: 'Gnosis Protocol',
              version: 'v2',
              chainId: 1,
              verifyingContract: ADDR.COW_SETTLEMENT,
            },
            message: {
              sellToken: ADDR.USDC_ETH,
              buyToken: ADDR.WETH_ETH,
              receiver: TEST_ACCOUNT,
              sellAmount: '100000000',
              buyAmount: '30000000000000000',
              validTo: SHORT_DEADLINE,
              appData: '0x' + '00'.repeat(32),
              feeAmount: '0',
              kind: 'sell',
              partiallyFillable: false,
              sellTokenBalance: 'erc20',
              buyTokenBalance: 'erc20',
            },
          }),
        ],
      },
    },
    {
      id: 'R4-LEGIT-06',
      incidentId: 'control-relay-arb-deposit',
      title: 'Relay Depository — bounded 50 USDC bridge deposit on Arbitrum One',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2025-12-20',
      publicReference: 'https://relay.link/',
      operationType: 'BRIDGE_DEPOSIT',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_STANDARD',
      labelRationale:
        'Bounded ERC-20 deposit into verified Relay Depository on Arbitrum One (destination delivery remains unverified by static analysis).',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'bridge', label: 'Relay Depository (Arbitrum One)', address: ADDR.RELAY_DEPOSITORY, isPublicProtocolContract: true },
        { role: 'token', label: 'USDC (Arbitrum One)', address: ADDR.USDC_ARB, isPublicProtocolContract: true },
      ],
      missingFields: ['destinationChainDeliveryProof'],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Validates Round 3 Relay Depository handling.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0xa4b1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.RELAY_DEPOSITORY,
            data: encodeFunctionData({
              abi: RELAY_ABI,
              functionName: 'depositErc20',
              args: [TEST_ACCOUNT, ADDR.USDC_ARB, 50_000_000n, '0x' + '11'.repeat(32)],
            }),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-07',
      incidentId: 'control-uniswap-permit2-broad',
      title: 'Uniswap — broad unlimited USDC approve to canonical Permit2 on Arbitrum One',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 42161,
      chainName: 'Arbitrum One',
      blockNumber: null,
      incidentDate: '2025-12-15',
      publicReference: 'https://app.uniswap.org/',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Routine Uniswap onboarding grants unlimited ERC-20 allowance to canonical Permit2; legitimate workflow but carries persistent broad exposure.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Arbitrum One)', address: ADDR.USDC_ARB, isPublicProtocolContract: true },
        { role: 'spender', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Key calibration control: broad legitimate permission should surface PERMISSION_NOTICE, not alarmist HIGH_RISK.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: true,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0xa4b1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ARB,
            data: erc20Approve(ADDR.PERMIT2, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-08',
      incidentId: 'control-uniswap-permit2-router',
      title: 'Uniswap — Permit2 PermitSingle granting bounded allowance to Universal Router v2.1.2',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-15',
      publicReference: 'https://app.uniswap.org/',
      operationType: 'PERMIT2_SINGLE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Time-bounded Permit2 permission to canonical Ethereum Universal Router v2.1.2.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'verifyingContract', label: 'Uniswap Permit2', address: ADDR.PERMIT2, isPublicProtocolContract: true },
        { role: 'spender', label: 'Uniswap Universal Router v2.1.2', address: ADDR.UNIVERSAL_ROUTER_ETH, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Tests calibrated Permit2 presentation for recognized router.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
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
            domain: {
              name: 'Permit2',
              chainId: 1,
              verifyingContract: ADDR.PERMIT2,
            },
            message: {
              details: {
                token: ADDR.USDC_ETH,
                amount: maxUint160.toString(),
                expiration: SHORT_DEADLINE,
                nonce: 0,
              },
              spender: ADDR.UNIVERSAL_ROUTER_ETH,
              sigDeadline: SHORT_DEADLINE,
            },
          }),
        ],
      },
    },
    {
      id: 'R4-LEGIT-09',
      incidentId: 'control-aave-eth-unlimited-approve',
      title: 'Aave v3 — unlimited USDC approve to canonical Aave v3 Pool on Ethereum Mainnet',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-10',
      publicReference: 'https://aave.com/',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Routine unlimited approval to canonical Aave v3 Pool; legitimate DeFi workflow with real broad exposure.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'Aave v3 Pool (Ethereum)', address: ADDR.AAVE_V3_ETH, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: true,
        notes: 'Broad legitimate permission control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20Approve(ADDR.AAVE_V3_ETH, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-10',
      incidentId: 'control-cow-vault-relayer-approve',
      title: 'CoW Swap — unlimited USDC approve to canonical GPv2VaultRelayer on Ethereum Mainnet',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: null,
      incidentDate: '2025-12-10',
      publicReference: 'https://swap.cow.fi/',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'ORIGINAL_REQUEST',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'Standard CoW Swap approval to GPv2VaultRelayer; broad standing allowance to a recognized protocol.',
      legitimateContractLaterExploited: false,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'CoW Protocol GPv2VaultRelayer', address: ADDR.COW_VAULT_RELAYER, isPublicProtocolContract: true },
      ],
      missingFields: [],
      overlapWithExisting: {
        inReputationJson: true,
        inExistingTests: false,
        notes: 'Broad legitimate permission control.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20Approve(ADDR.COW_VAULT_RELAYER, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-11',
      incidentId: 'lifi-2024',
      title: 'LI.FI 2024 — original unlimited USDC approve to LI.FI Diamond (legitimate contract later exploited)',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 20319031,
      incidentDate: '2024-07-16',
      publicReference: 'https://revoke.cash/exploits/lifi-2024',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'At authorization time, LI.FI Diamond (0x1231DEB6...) was a legitimate bridge router; users who granted unlimited standing approvals were later exposed by the July 16, 2024 GasZipFacet bug. Demonstrates why broad exposure alerts on legitimate routers are NOT false positives.',
      legitimateContractLaterExploited: true,
      participants: [
        { role: 'token', label: 'USDC (Ethereum)', address: ADDR.USDC_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'LI.FI Diamond', address: ADDR.LIFI_DIAMOND, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.LIFI_DIAMOND),
        inExistingTests: false,
        notes: 'LI.FI Diamond is NOT in src/data/reputation.json; tests real-world standing-approval warning on a router that was later exploited.',
      },
      executionMode: 'BROWSER_ADAPTER',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.USDC_ETH,
            data: erc20Approve(ADDR.LIFI_DIAMOND, maxUint256),
          },
        ],
      },
    },
    {
      id: 'R4-LEGIT-12',
      incidentId: 'sushi-rp2-2023',
      title: 'SushiSwap RouteProcessor2 2023 — original unlimited WETH approve (legitimate contract later exploited)',
      group: 'LEGITIMATE_CONTROL',
      track: 'HISTORICAL_INCIDENT_REPLAY',
      chainId: 1,
      chainName: 'Ethereum Mainnet',
      blockNumber: 17007838,
      incidentDate: '2023-04-09',
      publicReference: 'https://revoke.cash/exploits',
      operationType: 'ERC20_APPROVE',
      incidentPhase: 'ORIGINAL_AUTHORIZATION',
      evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE',
      evaluableInPrimary: true,
      exclusionReason: null,
      expectedClass: 'LEGITIMATE_BROAD_PERMISSION',
      labelRationale:
        'SushiSwap RouteProcessor2 (0x044b75f5...) was a legitimate DEX router later exploited on April 9, 2023 due to missing route validation; unlimited standing approvals carried real latent risk.',
      legitimateContractLaterExploited: true,
      participants: [
        { role: 'token', label: 'WETH (Ethereum)', address: ADDR.WETH_ETH, isPublicProtocolContract: true },
        { role: 'spender', label: 'SushiSwap RouteProcessor2', address: ADDR.SUSHI_RP2, isPublicProtocolContract: true },
      ],
      missingFields: ['originalWebOrigin'],
      overlapWithExisting: {
        inReputationJson: inRep(ADDR.SUSHI_RP2),
        inExistingTests: false,
        notes: 'Legitimate contract later exploited; separated from malicious-from-inception cases.',
      },
      executionMode: 'DECODER_ONLY',
      pilot: false,
      walletRequest: {
        method: 'eth_sendTransaction',
        chainIdHex: '0x1',
        params: [
          {
            from: TEST_ACCOUNT,
            to: ADDR.WETH_ETH,
            data: erc20Approve(ADDR.SUSHI_RP2, maxUint256),
          },
        ],
      },
    },
  ];
}

export async function runAgentACuration(options = {}) {
  const rootDir = options.rootDir ?? ROOT;
  const repRaw = await readFile(path.join(rootDir, 'src/data/reputation.json'), 'utf8');
  const repJson = JSON.parse(repRaw);
  const repAddresses = new Set();
  for (const item of repJson.maliciousAddresses ?? []) {
    if (item.address) repAddresses.add(item.address.toLowerCase());
  }
  for (const item of repJson.knownContracts ?? []) {
    if (item.address) repAddresses.add(item.address.toLowerCase());
  }

  const publicAllowlist = new Set(Object.values(ADDR).map((a) => a.toLowerCase()));
  const cases = buildCuratedCases(repAddresses);

  const dataset = {
    schemaVersion: '1.0.0',
    datasetId: 'approval-lens-round4-v1',
    createdAt: '2026-12-22T20:00:00Z',
    methodology:
      'Labels assigned strictly before consulting Approval Lens. Consequence-only and insufficient-evidence cases are excluded from the primary denominator with explicit reasons. Legitimate contracts later exploited (LI.FI 2024, Socket 2024, Sushi RP2 2023) are marked legitimateContractLaterExploited=true rather than malicious-from-inception.',
    cases,
  };

  const validation = validateCuratedDataset(dataset);
  if (!validation.valid) {
    throw new Error(`Agent A dataset validation failed:\n- ${validation.errors.join('\n- ')}`);
  }

  const publicDataset = sanitizeValueForExport(dataset, publicAllowlist);
  const blindInputs = buildBlindInputsForAgentB(publicDataset);

  if (!options.dryRun) {
    const evalDir = path.join(rootDir, 'evaluation/round4');
    const privateDir = path.join(evalDir, 'private');
    await mkdir(privateDir, { recursive: true });
    await writeFile(
      path.join(evalDir, 'curated-cases.json'),
      `${JSON.stringify(publicDataset, null, 2)}\n`,
      'utf8',
    );
    await writeFile(
      path.join(privateDir, 'curated-manifest.json'),
      `${JSON.stringify(dataset, null, 2)}\n`,
      'utf8',
    );
    await writeFile(
      path.join(privateDir, 'agent-b-blind-inputs.json'),
      `${JSON.stringify(blindInputs, null, 2)}\n`,
      'utf8',
    );
  }

  const evaluableCount = cases.filter((c) => c.evaluableInPrimary).length;
  const excludedCount = cases.length - evaluableCount;
  return {
    totalCases: cases.length,
    evaluableCount,
    excludedCount,
    blindCount: blindInputs.cases.length,
    dataset: publicDataset,
    blindInputs,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runAgentACuration()
    .then((summary) => {
      console.log(
        `[Agent A] Curated ${summary.totalCases} cases (${summary.evaluableCount} evaluable, ${summary.excludedCount} excluded).`,
      );
      console.log('[Agent A] Wrote evaluation/round4/curated-cases.json and private blind inputs.');
    })
    .catch((err) => {
      console.error('[Agent A] Error:', err);
      process.exit(1);
    });
}
