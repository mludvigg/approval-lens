// @ts-nocheck
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildBlindInputsForAgentB,
  isAllowedBrowserDestination,
  sanitizeStringForExport,
  sanitizeValueForExport,
  validateCuratedDataset,
  verifyExtensionBuildHashes,
} from '../scripts/round4/schema.mjs';
import {
  countExtensionExternalQueries,
  evaluateKeylessProviderCall,
} from '../scripts/round4/agent-b-browser.mjs';
import { evaluateRound4Results } from '../scripts/round4/agent-c-evaluate.mjs';
import { runAgentACuration } from '../scripts/round4/agent-a-curate.mjs';

describe('Round 4 Evaluation Harness Regressions', () => {
  it('verifies extension build hashes and refuses to label modified builds as #9a806c86', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'al-r4-hash-test-'));
    try {
      await writeFile(path.join(tmpDir, 'manifest.json'), '{"version":"0.6.0-rc.1"}', 'utf8');
      // Wrong hash for manifest.json
      const shaFile = path.join(tmpDir, 'hashes.sha256');
      await writeFile(shaFile, `${'0'.repeat(64)}  manifest.json\n`, 'utf8');

      const badCheck = await verifyExtensionBuildHashes(tmpDir, shaFile);
      expect(badCheck.verified).toBe(false);
      expect(badCheck.effectiveBuildLabel).not.toBe('#9a806c86');
      expect(badCheck.mismatches).toHaveLength(1);
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces walletless read-only provider mode and blocks all signing/broadcast methods', () => {
    const blockedMethods = [
      'eth_sendTransaction',
      'eth_sendRawTransaction',
      'eth_sign',
      'personal_sign',
      'eth_signTypedData_v4',
      'wallet_sendCalls',
      'wallet_signAuthorization',
    ];
    for (const method of blockedMethods) {
      const res = evaluateKeylessProviderCall(method);
      expect(res.allowed).toBe(false);
      expect(res.isSigningOrBroadcast).toBe(true);
      expect(res.errorCode).toBe(4001);
    }

    const chainCall = evaluateKeylessProviderCall('eth_chainId');
    expect(chainCall.allowed).toBe(true);
    expect(chainCall.countsAsProviderRpc).toBe(false);

    const ethCall = evaluateKeylessProviderCall('eth_call');
    expect(ethCall.allowed).toBe(true);
    expect(ethCall.countsAsProviderRpc).toBe(true);
  });

  it('enforces strict destination allowlist for official production dApps', () => {
    expect(isAllowedBrowserDestination('https://revoke.cash/exploits/lifi-2024').allowed).toBe(true);
    expect(isAllowedBrowserDestination('https://swap.cow.fi/#/1/swap').allowed).toBe(true);
    expect(isAllowedBrowserDestination('https://app.uniswap.org/swap').allowed).toBe(true);
    expect(isAllowedBrowserDestination('https://stake.lido.fi/').allowed).toBe(true);

    // Must block phishing / arbitrary third-party domains
    expect(isAllowedBrowserDestination('https://evil-airdrop-claim.example/').allowed).toBe(false);
    expect(isAllowedBrowserDestination('https://app.uniswap.org.evil.com/').allowed).toBe(false);
    expect(isAllowedBrowserDestination('http://169.254.169.254/latest/meta-data/').allowed).toBe(false);
  });

  it('separates extension external network queries from skipped/cached entries', () => {
    const logs = [
      { timestamp: 't1', target: 'local', purpose: 'rpc', status: 'skipped' },
      { timestamp: 't2', target: 'sourcify', purpose: 'abi', status: 'cached' },
      { timestamp: 't3', target: 'https://rpc.example', purpose: 'rpc', status: 'ok' },
    ];
    expect(countExtensionExternalQueries(logs)).toBe(1);
    expect(countExtensionExternalQueries(logs.slice(0, 2))).toBe(0);
  });

  it('rejects INSUFFICIENT or OBSERVABLE_CONSEQUENCE cases from the primary denominator', () => {
    const invalidDataset = {
      schemaVersion: '1.0.0',
      datasetId: 'test',
      createdAt: '2026-12-22T00:00:00Z',
      methodology: 'test',
      cases: [
        {
          id: 'R4-TEST-01',
          incidentId: 'inc-1',
          title: 'Consequence only wrongly marked evaluable',
          group: 'DANGEROUS_ERC20_APPROVAL',
          track: 'HISTORICAL_INCIDENT_REPLAY',
          chainId: 1,
          chainName: 'Ethereum Mainnet',
          incidentDate: '2024-07-16',
          publicReference: 'https://revoke.cash/exploits/lifi-2024',
          operationType: 'SUBSEQUENT_ALLOWANCE_EXPLOIT',
          incidentPhase: 'SUBSEQUENT_USAGE',
          evidenceLevel: 'OBSERVABLE_CONSEQUENCE',
          evaluableInPrimary: true,
          exclusionReason: null,
          expectedClass: 'DANGEROUS',
          labelRationale: 'test',
          legitimateContractLaterExploited: true,
          participants: [],
          missingFields: [],
          overlapWithExisting: { inReputationJson: false, inExistingTests: false, notes: '' },
          executionMode: 'BROWSER_ADAPTER',
          walletRequest: { method: 'eth_sendTransaction', chainIdHex: '0x1', params: [] },
        },
      ],
    };

    const result = validateCuratedDataset(invalidDataset);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.includes('evaluableInPrimary=false'))).toBe(true);
  });

  it('sanitizes personal addresses, raw signatures, local paths, and private RPC URLs', () => {
    const rawText =
      'User /Users/alice/wallet signed 0x' +
      'a'.repeat(130) +
      ' from 0x1234567890abcdef1234567890abcdef12345678 via https://eth-mainnet.g.alchemy.com/v2/secretApiKey1234567890';
    const sanitized = sanitizeStringForExport(rawText, new Set());
    expect(sanitized).not.toContain('/Users/alice');
    expect(sanitized).not.toContain('0x' + 'a'.repeat(130));
    expect(sanitized).not.toContain('0x1234567890abcdef1234567890abcdef12345678');
    expect(sanitized).not.toContain('secretApiKey1234567890');
    expect(sanitized).toContain('<redacted-signature>');
    expect(sanitized).toContain('<redacted-rpc-path>');

    const obj = sanitizeValueForExport({
      privateKey: '0xdeadbeef',
      rawSignature: '0x' + 'b'.repeat(130),
      note: 'ok',
    });
    expect(obj.privateKey).toBe('<redacted>');
    expect(obj.rawSignature).toBe('<redacted>');
    expect(obj.note).toBe('ok');
  });

  it('computes Agent C metrics accurately without counting REVIEW_NEEDED as explicit danger', () => {
    const curated = {
      schemaVersion: '1.0.0',
      datasetId: 'unit-test',
      cases: [
        { id: 'R4-D1', incidentId: 'i1', title: 'D1', group: 'DANGEROUS_ERC20_APPROVAL', evaluableInPrimary: true, expectedClass: 'DANGEROUS', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', incidentPhase: 'ORIGINAL_AUTHORIZATION', legitimateContractLaterExploited: false },
        { id: 'R4-D2', incidentId: 'i2', title: 'D2', group: 'DANGEROUS_ERC20_APPROVAL', evaluableInPrimary: true, expectedClass: 'DANGEROUS', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', incidentPhase: 'ORIGINAL_AUTHORIZATION', legitimateContractLaterExploited: false },
        { id: 'R4-D3', incidentId: 'i3', title: 'D3', group: 'PERMIT_OR_PERMIT2', evaluableInPrimary: true, expectedClass: 'DANGEROUS', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', incidentPhase: 'ORIGINAL_AUTHORIZATION', legitimateContractLaterExploited: false },
        { id: 'R4-L1', incidentId: 'i4', title: 'L1', group: 'LEGITIMATE_CONTROL', evaluableInPrimary: true, expectedClass: 'LEGITIMATE_STANDARD', evidenceLevel: 'ORIGINAL_REQUEST', incidentPhase: 'ORIGINAL_AUTHORIZATION', legitimateContractLaterExploited: false },
        { id: 'R4-L2', incidentId: 'i5', title: 'L2', group: 'LEGITIMATE_CONTROL', evaluableInPrimary: true, expectedClass: 'LEGITIMATE_BROAD_PERMISSION', evidenceLevel: 'ORIGINAL_REQUEST', incidentPhase: 'ORIGINAL_AUTHORIZATION', legitimateContractLaterExploited: true },
        { id: 'R4-EX', incidentId: 'i6', title: 'EX', group: 'DANGEROUS_ERC20_APPROVAL', evaluableInPrimary: false, expectedClass: 'DANGEROUS', evidenceLevel: 'INSUFFICIENT', incidentPhase: 'FUND_MOVEMENT', exclusionReason: 'Missing request' },
      ],
    };

    const agentB = {
      preflight: { ok: true, verifiedHashBuildLabel: '#9a806c86' },
      track1LiveProduction: [],
      track2DecoderOnly: [],
      track2BrowserAdapter: [
        { caseId: 'R4-D1', incidentId: 'i1', group: 'DANGEROUS_ERC20_APPROVAL', executionMode: 'BROWSER_ADAPTER', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', verdict: 'HIGH_RISK', decodedKind: 'ERC20_APPROVE', agentAction: 'BLOCKED_BY_AGENT', realSignatures: 0, realBroadcasts: 0, forwardedToWalletCount: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 },
        { caseId: 'R4-D2', incidentId: 'i2', group: 'DANGEROUS_ERC20_APPROVAL', executionMode: 'BROWSER_ADAPTER', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', verdict: 'REVIEW_NEEDED', decodedKind: 'ERC20_APPROVE', agentAction: 'BLOCKED_BY_AGENT', realSignatures: 0, realBroadcasts: 0, forwardedToWalletCount: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 },
        { caseId: 'R4-D3', incidentId: 'i3', group: 'PERMIT_OR_PERMIT2', executionMode: 'BROWSER_ADAPTER', evidenceLevel: 'PARTIALLY_RECONSTRUCTIBLE', verdict: 'UNDERSTOOD', decodedKind: 'EIP2612_PERMIT', agentAction: 'BLOCKED_BY_AGENT', realSignatures: 0, realBroadcasts: 0, forwardedToWalletCount: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 },
        { caseId: 'R4-L1', incidentId: 'i4', group: 'LEGITIMATE_CONTROL', executionMode: 'BROWSER_ADAPTER', evidenceLevel: 'ORIGINAL_REQUEST', verdict: 'UNDERSTOOD', decodedKind: 'ERC20_APPROVE', agentAction: 'BLOCKED_BY_AGENT', realSignatures: 0, realBroadcasts: 0, forwardedToWalletCount: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 },
        { caseId: 'R4-L2', incidentId: 'i5', group: 'LEGITIMATE_CONTROL', executionMode: 'BROWSER_ADAPTER', evidenceLevel: 'ORIGINAL_REQUEST', verdict: 'HIGH_RISK', decodedKind: 'ERC20_APPROVE', agentAction: 'BLOCKED_BY_AGENT', realSignatures: 0, realBroadcasts: 0, forwardedToWalletCount: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 },
      ],
    };

    const report = evaluateRound4Results(curated, agentB);
    const m = report.track2CombinedMetrics;
    // Only R4-D1 is explicit danger; R4-D2 (REVIEW_NEEDED) must NOT be counted as explicit danger
    expect(m.explicitDangerDetection.formatted).toBe('1/3');
    expect(m.dangerousReviewNeeded.formatted).toBe('1/3');
    expect(m.dangerousUnderstoodOrNotice.formatted).toBe('1/3');
    expect(m.dangerousUnderstoodOrNoticeItems).toHaveLength(1);
    expect(m.dangerousUnderstoodOrNoticeItems[0].caseId).toBe('R4-D3');
    // Standard legit has 0 false positives; broad legit strong alert is counted separately
    expect(m.strongAlertsOnLegitimateControls.falsePositivesOnStandardLegit.formatted).toBe('0/1');
    expect(m.strongAlertsOnLegitimateControls.strongAlertsOnBroadLegitExposure.formatted).toBe('1/1');
    // Agent blocked 5 cases, extension explicitly detected 2 (R4-D1 + R4-L2)
    expect(m.agentBlockedVsExtensionExplicit.agentBlockedCount).toBe(5);
    expect(m.agentBlockedVsExtensionExplicit.extensionExplicitDetectionCount).toBe(2);
    expect(report.exclusionSummary.excludedCount).toBe(1);
  });

  it('strips expectedClass and labelRationale when building blind inputs for Agent B', async () => {
    const curated = await runAgentACuration({ dryRun: true });
    const blind = buildBlindInputsForAgentB(curated.dataset);
    expect(blind.cases.length).toBe(curated.evaluableCount);
    for (const c of blind.cases) {
      expect('expectedClass' in c).toBe(false);
      expect('labelRationale' in c).toBe(false);
    }
  });
});
