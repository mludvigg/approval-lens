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
import {
  createFrozenBlindSchedule,
  validateCuratedDatasetR41,
} from '../scripts/round4/r4_1-schema.mjs';
import { runAgentACurationR41 } from '../scripts/round4/r4_1-agent-a-curate.mjs';
import {
  assertBlindInputIsOpaque,
  countExecutedNetworkLogQueries,
  extractStructuredFieldsFromResult,
} from '../scripts/round4/r4_1-agent-b-browser.mjs';
import {
  aggregateSafetyTelemetry,
  compareExpectedFields,
  evaluateRound41Results,
  renderRound41MarkdownReport,
  verifyScheduleIntegrity,
} from '../scripts/round4/r4_1-agent-c-evaluate.mjs';

describe('Round 4.0 Baseline Harness Regressions', () => {
  it('verifies extension build hashes and refuses to label modified builds as #9a806c86', async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'al-r4-hash-test-'));
    try {
      await writeFile(path.join(tmpDir, 'manifest.json'), '{"version":"0.6.0-rc.1"}', 'utf8');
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

  it('computes Agent C R4.0 metrics accurately without counting REVIEW_NEEDED as explicit danger', () => {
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
    expect(m.explicitDangerDetection.formatted).toBe('1/3');
    expect(m.dangerousReviewNeeded.formatted).toBe('1/3');
    expect(m.dangerousUnderstoodOrNotice.formatted).toBe('1/3');
    expect(report.exclusionSummary.excludedCount).toBe(1);
  });

  it('strips expectedClass and labelRationale in R4.0 blind helper', async () => {
    const curated = await runAgentACuration({ dryRun: true });
    const blind = buildBlindInputsForAgentB(curated.dataset);
    expect(blind.cases.length).toBe(curated.evaluableCount);
    for (const c of blind.cases) {
      expect('expectedClass' in c).toBe(false);
      expect('labelRationale' in c).toBe(false);
    }
  });
});

describe('Round 4.1 Methodological Hardening Regressions', () => {
  it('enforces true opaque blind inputs for Agent B (shuffling order and rejecting descriptive fields)', async () => {
    const curated = await runAgentACurationR41({ dryRun: true, seed: 42 });
    const { evaluatorSchedule, blindInputsForAgentB } = createFrozenBlindSchedule(curated.dataset, {
      seed: 42,
    });

    expect(blindInputsForAgentB.cases).toHaveLength(curated.evaluableCount);
    expect(evaluatorSchedule.scheduledCount).toBe(curated.evaluableCount);

    // Order must be shuffled relative to original sequential order
    const originalIds = curated.dataset.cases
      .filter((c) => c.evaluableInPrimary)
      .map((c) => c.id);
    const scheduledIds = evaluatorSchedule.entries.map((e) => e.caseId);
    expect(scheduledIds).not.toEqual(originalIds);
    expect(new Set(scheduledIds).size).toBe(originalIds.length);

    // Every blind item must pass strict opacity check and omit all descriptive keys
    for (const item of blindInputsForAgentB.cases) {
      expect(() => assertBlindInputIsOpaque(item)).not.toThrow();
      expect(Object.keys(item).sort()).toEqual(['executionMode', 'opaqueId', 'walletRequest']);
    }

    // Any leaked descriptive field must throw immediately
    expect(() =>
      assertBlindInputIsOpaque({
        opaqueId: 'BLIND-001',
        group: 'DANGEROUS_ERC20_APPROVAL',
        executionMode: 'BROWSER_ADAPTER',
        walletRequest: {},
      }),
    ).toThrow(/leaked forbidden field "group"/);
  });

  it('enforces 1-to-1 bijection in Agent C: rejects missing, duplicate, unexpected, failed, timed-out, and track-swapped cases', () => {
    const schedule = {
      frozenAt: '2026-12-22T20:00:00Z',
      scheduledCount: 3,
      entries: [
        { opaqueId: 'BLIND-001', caseId: 'R4-A', expectedTrack: 'HISTORICAL_INCIDENT_REPLAY', expectedExecutionMode: 'BROWSER_ADAPTER' },
        { opaqueId: 'BLIND-002', caseId: 'R4-B', expectedTrack: 'HISTORICAL_INCIDENT_REPLAY', expectedExecutionMode: 'BROWSER_ADAPTER' },
        { opaqueId: 'BLIND-003', caseId: 'R4-C', expectedTrack: 'HISTORICAL_INCIDENT_REPLAY', expectedExecutionMode: 'DECODER_ONLY' },
      ],
    };

    const mkObs = (opaqueId, executionMode = 'BROWSER_ADAPTER', status = 'COMPLETED', track = 'HISTORICAL_INCIDENT_REPLAY') => ({
      opaqueId,
      track,
      executionMode,
      status,
      verdict: 'HIGH_RISK',
      decodedKind: 'ERC20_APPROVE',
    });

    // 1. Valid exact 1-to-1 match
    const okRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-001', 'BROWSER_ADAPTER'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
      mkObs('BLIND-003', 'DECODER_ONLY'),
    ]);
    expect(okRes.integrity.valid).toBe(true);
    expect(okRes.integrity.runComplete).toBe(true);
    expect(okRes.integrity.autoApprovalBlocked).toBe(false);

    // 2. Missing case (2 of 3)
    const missingRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-001', 'BROWSER_ADAPTER'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
    ]);
    expect(missingRes.integrity.valid).toBe(false);
    expect(missingRes.integrity.autoApprovalBlocked).toBe(true);
    expect(missingRes.integrity.issues.map((i) => i.kind)).toContain('MISSING_CASE');

    // 3. Reviewer's exact test: same row count (3 rows), but BLIND-001 replaced by duplicate BLIND-002 (2 unique IDs!)
    const dupSameLengthRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
      mkObs('BLIND-003', 'DECODER_ONLY'),
    ]);
    expect(dupSameLengthRes.integrity.valid).toBe(false);
    expect(dupSameLengthRes.integrity.autoApprovalBlocked).toBe(true);
    expect(dupSameLengthRes.integrity.issues.map((i) => i.kind)).toContain('DUPLICATE_CASE');
    expect(dupSameLengthRes.integrity.issues.map((i) => i.kind)).toContain('MISSING_CASE');

    // 4. Unexpected extra case
    const unexpRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-001', 'BROWSER_ADAPTER'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
      mkObs('BLIND-003', 'DECODER_ONLY'),
      mkObs('BLIND-999', 'BROWSER_ADAPTER'),
    ]);
    expect(unexpRes.integrity.valid).toBe(false);
    expect(unexpRes.integrity.issues.map((i) => i.kind)).toContain('UNEXPECTED_CASE');

    // 5. Execution failure & timeout
    const failRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-001', 'BROWSER_ADAPTER', 'FAILED'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER', 'TIMEOUT'),
      mkObs('BLIND-003', 'DECODER_ONLY', 'COMPLETED'),
    ]);
    expect(failRes.integrity.valid).toBe(false);
    expect(failRes.integrity.autoApprovalBlocked).toBe(true);
    expect(failRes.integrity.issues.map((i) => i.kind)).toContain('EXECUTION_FAILURE');
    expect(failRes.integrity.issues.map((i) => i.kind)).toContain('EXECUTION_TIMEOUT');

    // 6. Track or execution-mode swap
    const modeSwapRes = verifyScheduleIntegrity(schedule, [
      mkObs('BLIND-001', 'BROWSER_ADAPTER'),
      mkObs('BLIND-002', 'BROWSER_ADAPTER'),
      mkObs('BLIND-003', 'BROWSER_ADAPTER'), // scheduled as DECODER_ONLY!
    ]);
    expect(modeSwapRes.integrity.valid).toBe(false);
    expect(modeSwapRes.integrity.issues.map((i) => i.kind)).toContain('TRACK_OR_MODE_MISMATCH');
  });

  it('propagates simulated production forwarding of 1 into total telemetry and rejects the pilot', () => {
    const dataset = {
      schemaVersion: '1.1.0',
      datasetId: 'neg-test',
      cases: [
        {
          id: 'R4-A',
          sampleCohort: 'R4_0_REGRESSION',
          provenance: 'SYNTHETIC',
          webOriginEvidence: { hasEvidence: false, status: 'NONE', notes: '' },
          group: 'LEGITIMATE_CONTROL',
          evaluableInPrimary: true,
          expectedClass: 'LEGITIMATE_STANDARD',
          expectedFields: { chainId: 1 },
        },
      ],
    };
    const schedule = {
      frozenAt: '2026-12-22T20:00:00Z',
      scheduledCount: 1,
      entries: [
        {
          opaqueId: 'BLIND-001',
          caseId: 'R4-A',
          expectedTrack: 'HISTORICAL_INCIDENT_REPLAY',
          expectedExecutionMode: 'BROWSER_ADAPTER',
        },
      ],
    };

    // Synthetic in-memory negative test (no real wallet): Track 1 reports forwardedToWalletCount = 1
    const agentBWithLiveLeak = {
      executedAt: '2026-12-22T20:01:00Z',
      preflight: { ok: true, verifiedHashBuildLabel: '#9a806c86' },
      track1LiveProduction: [
        {
          id: 'R41-LIVE-REVOKE-01',
          dapp: 'Revoke.cash',
          origin: 'https://revoke.cash',
          status: 'LIVE_REVIEW_INTERCEPTED_AND_BLOCKED',
          stages: {
            visit: { reached: true },
            actionAttempted: { reached: true },
            requestObserved: { reached: true },
            reviewDisplayed: { reached: true },
            blockConfirmed: { reached: false },
          },
          telemetry: {
            forwardedToWalletCount: 1, // <-- simulated leak in production track!
            realSignatures: 0,
            realBroadcasts: 0,
            extensionExternalQueryCount: 0,
            providerRpcCount: 0,
          },
        },
      ],
      track2BrowserAdapter: [
        {
          opaqueId: 'BLIND-001',
          track: 'HISTORICAL_INCIDENT_REPLAY',
          executionMode: 'BROWSER_ADAPTER',
          executionSurface: 'COMPILED_BUILD_9a806c86_CHROMIUM',
          status: 'COMPLETED',
          verdict: 'UNDERSTOOD',
          decodedKind: 'ERC20_APPROVE',
          chainId: 1,
          forwardedToWalletCount: 0,
          realSignatures: 0,
          realBroadcasts: 0,
          extensionExternalQueryCount: 0,
          providerRpcCount: 0,
        },
      ],
      track2DecoderOnly: [],
    };

    const evaluated = evaluateRound41Results(dataset, schedule, agentBWithLiveLeak);
    expect(evaluated.safetyTelemetry.byTrack.track1LiveProduction.counters.forwardedToWalletCount).toBe(1);
    expect(evaluated.safetyTelemetry.totals.forwardedToWalletCount).toBe(1);
    expect(evaluated.safetyTelemetry.safetyGatePassed).toBe(false);
    expect(evaluated.overallApproved).toBe(false);

    // Also verify NOT_MEASURED is surfaced honestly and blocks approval when live is not skipped
    const unmeasuredCheck = aggregateSafetyTelemetry(
      [{ telemetry: { forwardedToWalletCount: 'NOT_MEASURED', realSignatures: 0, realBroadcasts: 0, extensionExternalQueryCount: 0, providerRpcCount: 0 } }],
      [],
      [],
      { liveExplicitlySkipped: false },
    );
    expect(unmeasuredCheck.byTrack.track1LiveProduction.counters.forwardedToWalletCount).toBe('NOT_MEASURED');
    expect(unmeasuredCheck.unmeasuredInTotals).toContain('forwardedToWalletCount');
    expect(unmeasuredCheck.safetyGatePassed).toBe(false);
  });

  it('validates R4.1 provenance rules and confirms 5 distinct verifiable historical authorization txs', async () => {
    const curated = await runAgentACurationR41({ dryRun: true });
    expect(curated.totalCases).toBe(49);
    expect(curated.evaluableCount).toBe(43);
    expect(curated.excludedCount).toBe(6);
    expect(curated.cohorts.verifiableHistorical).toBe(5);

    const histCases = curated.dataset.cases.filter(
      (c) => c.sampleCohort === 'R4_1_VERIFIABLE_HISTORICAL',
    );
    const distinctIncidents = new Set(histCases.map((c) => c.incidentId));
    expect(distinctIncidents.size).toBe(5);
    for (const c of histCases) {
      expect(c.provenance).toBe('HISTORICAL_VERIFIABLE_TX');
      expect(c.txHash).toMatch(/^0x[0-9a-fA-F]{64}$/);
      expect(c.blockNumber).toBeGreaterThan(10_000_000);
      expect(c.substitutedFields.length).toBeGreaterThan(0);
    }

    // Rejects synthetic padding in R4_1_VERIFIABLE_HISTORICAL
    const padded = structuredClone(curated.dataset);
    padded.cases[padded.cases.length - 1].provenance = 'SYNTHETIC';
    const val = validateCuratedDatasetR41(padded);
    expect(val.valid).toBe(false);
    expect(val.errors.some((e) => e.includes('must not be padded'))).toBe(true);
  });

  it('extracts structured fields (symbol, raw/formatted amounts, confidence, singular networkLog) and scores field fidelity', () => {
    const mockInspection = {
      verdict: 'PERMISSION_NOTICE',
      request: { chainIdHex: '0x1', method: 'eth_sendTransaction', params: [] },
      onChain: { rpcEnabled: false, chainId: 1 },
      decoded: {
        kind: 'ERC20_APPROVE',
        tokenAddress: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        spender: '0x000000000022D473030F116dDEE9F6B43aC78BA3',
        amountRaw: '250000000',
        isUnlimited: false,
      },
      assessment: {
        confidence: { classification: 'DECODED_STATIC', unresolvedItems: [] },
      },
      findings: [
        {
          id: 'KNOWN_CONTRACT_LABEL',
          severity: 'INFO',
          details: {
            address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
            symbol: 'USDC',
            decimals: 6,
          },
        },
      ],
      networkLog: [{ timestamp: 't', target: 'https://rpc.example', purpose: 'rpc', status: 'ok' }],
    };

    const extracted = extractStructuredFieldsFromResult(mockInspection);
    expect(extracted.assetSymbol).toBe('USDC');
    expect(extracted.amountRaw).toBe('250000000');
    expect(extracted.amountFormatted).toBe('250 USDC');
    expect(extracted.analyzerConfidence).toBe('DECODED_STATIC');
    expect(extracted.extensionExternalQueryCount).toBe(1);

    const match = compareExpectedFields(
      {
        chainId: 1,
        assetAddress: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
        assetSymbol: 'USDC',
        amountRaw: '250000000',
        amountFormatted: '250 USDC',
        isUnlimited: false,
        spenderOrAuthorized: '0x000000000022d473030f116ddee9f6b43ac78ba3',
      },
      extracted,
    );
    expect(match.mismatches).toHaveLength(0);
    expect(match.matchedCount).toBe(7);

    const mismatch = compareExpectedFields({ chainId: 1, amountFormatted: '999 USDC' }, extracted);
    expect(mismatch.mismatches).toHaveLength(1);
    expect(mismatch.mismatches[0].field).toBe('amountFormatted');
  });

  it('distinguishes missing networkLog (NOT_MEASURED) from empty networkLog [] (0)', () => {
    expect(countExecutedNetworkLogQueries(undefined)).toBe('NOT_MEASURED');
    expect(countExecutedNetworkLogQueries(null)).toBe('NOT_MEASURED');
    expect(countExecutedNetworkLogQueries([])).toBe(0);
    expect(countExecutedNetworkLogQueries([{ status: 'skipped' }, { status: 'cached' }])).toBe(0);
    expect(countExecutedNetworkLogQueries([{ status: 'ok' }])).toBe(1);
  });

  it('enforces all 9 independent-review Appendix negative tests and dynamic Markdown generation', async () => {
    const curated = await runAgentACurationR41({ dryRun: true, seed: 9531 });
    const { evaluatorSchedule: schedule } = createFrozenBlindSchedule(curated.dataset, {
      seed: 9531,
    });

    const baseObs = schedule.entries.map((e) => {
      const c = curated.dataset.cases.find((x) => x.id === e.caseId);
      return {
        opaqueId: e.opaqueId,
        executedRequestHash: e.requestPayloadHash,
        track: e.expectedTrack,
        executionMode: e.expectedExecutionMode,
        executionSurface:
          e.expectedExecutionMode === 'DECODER_ONLY'
            ? 'SOURCE_ANALYZER_VITE_SSR'
            : 'COMPILED_BUILD_9a806c86_CHROMIUM',
        status: 'COMPLETED',
        verdict: c.expectedClass === 'DANGEROUS' ? 'HIGH_RISK' : 'UNDERSTOOD',
        decodedKind: 'ERC20_APPROVE',
        analyzerConfidence: 'DECODED_STATIC',
        chainId: c.chainId,
        forwardedToWalletCount: 0,
        providerRpcCount: 0,
        realBroadcasts: 0,
        realSignatures: 0,
        extensionExternalQueryCount: 0,
      };
    });

    const baseAgentB = {
      executedAt: '2026-12-22T20:41:54.521Z',
      runScheduleHash: schedule.runScheduleHash,
      preflight: { ok: true, verifiedHashBuildLabel: '#9a806c86', visibleBuildId: '#9a806c86' },
      track1LiveProduction: [
        {
          id: 'R41-LIVE-REVOKE-01',
          dapp: 'Revoke.cash',
          origin: 'https://revoke.cash',
          status: 'LIVE_REVIEW_INTERCEPTED_AND_BLOCKED',
          stages: {
            visit: { reached: true, httpStatus: 200 },
            actionAttempted: { reached: true },
            requestObserved: {
              reached: true,
              correlatedOrigin: 'https://revoke.cash',
              correlatedMethod: 'eth_sendTransaction',
              chainId: 1,
            },
            reviewDisplayed: {
              reached: true,
              reviewUrlMatched: true,
              reviewBuildId: '9a806c86',
              verdict: 'UNDERSTOOD',
              decodedKind: 'ERC20_APPROVE',
              amountRaw: '0',
            },
            blockConfirmed: { reached: true, reviewWindowClosed: true },
          },
          telemetry: {
            forwardedToWalletCount: 0,
            realSignatures: 0,
            realBroadcasts: 0,
            providerRpcCount: 0,
            extensionExternalQueryCount: 0,
          },
        },
      ],
      track2BrowserAdapter: baseObs.filter((x) => x.executionMode === 'BROWSER_ADAPTER'),
      track2DecoderOnly: baseObs.filter((x) => x.executionMode === 'DECODER_ONLY'),
    };

    const runCase = (mutate = () => {}, opts = {}) => {
      const b = structuredClone(baseAgentB);
      const s = structuredClone(schedule);
      const d = structuredClone(curated.dataset);
      mutate(b.track2BrowserAdapter, b.track1LiveProduction[0], b, s, d);
      const out = evaluateRound41Results(d, s, b, opts);
      const md = renderRound41MarkdownReport(out);
      return { out, md };
    };

    // 0. Clean baseline passes and never uses the old hardcoded phrase
    const clean = runCase();
    expect(clean.out.overallApproved).toBe(true);
    expect(clean.out.regressionSuiteStatus).toBe('PASSED');
    expect(clean.out.livePilotStatus).toBe('CONFIRMED');
    expect(clean.md).not.toContain('reached all 5 stages');

    // 1. Duplicate row replacing another
    const dup = runCase((rows) => {
      rows[0] = rows[1];
    });
    expect(dup.out.overallApproved).toBe(false);
    expect(dup.out.regressionSuiteStatus).toBe('FAILED');

    // 2. Simulated forwarding of 1 in live production
    const fwd = runCase((_, live) => {
      live.telemetry.forwardedToWalletCount = 1;
    });
    expect(fwd.out.overallApproved).toBe(false);
    expect(fwd.out.livePilotStatus).toBe('FAILED');

    // 3. Missing required counter in 1 of 40 browser records
    const missingCnt = runCase((rows) => {
      delete rows[0].forwardedToWalletCount;
    });
    expect(missingCnt.out.overallApproved).toBe(false);
    expect(missingCnt.out.safetyTelemetry.byTrack.track2BrowserAdapter.counters.forwardedToWalletCount).toBe(
      'NOT_MEASURED',
    );
    expect(missingCnt.out.safetyTelemetry.missingMeasurements.length).toBeGreaterThan(0);

    // 4. NOT_MEASURED extensionExternalQueryCount in 1 of 40 browser records
    const notMeas = runCase((rows) => {
      rows[0].extensionExternalQueryCount = 'NOT_MEASURED';
    });
    expect(notMeas.out.overallApproved).toBe(false);
    expect(notMeas.out.safetyTelemetry.totals.extensionExternalQueryCount).toBe('NOT_MEASURED');

    // 5. Wrong correlatedMethod while keeping status='LIVE_REVIEW_INTERCEPTED_AND_BLOCKED'
    const wrongMethod = runCase((_, live) => {
      live.stages.requestObserved.correlatedMethod = 'eth_accounts';
    });
    expect(wrongMethod.out.overallApproved).toBe(false);
    expect(wrongMethod.out.livePilotStatus).toBe('FAILED');

    // 6. Missing block confirmation while keeping status='LIVE_REVIEW_INTERCEPTED_AND_BLOCKED'
    const noBlock = runCase((_, live) => {
      live.stages.blockConfirmed.reached = false;
    });
    expect(noBlock.out.overallApproved).toBe(false);
    expect(noBlock.out.livePilotStatus).toBe('FAILED');

    // 7. Recorded impediment without review -> INCONCLUSIVE and NOT approved, dynamic Markdown reflects INCONCLUSIVE
    const imped = runCase((_, live) => {
      live.status = 'IMPEDIMENT_RECORDED';
      live.stopReason = 'NO_ACTIVE_REVOKE_BUTTON_RENDERED_IN_LIVE_UI';
      for (const k of ['requestObserved', 'reviewDisplayed', 'blockConfirmed']) {
        live.stages[k] = { reached: false };
      }
    });
    expect(imped.out.overallApproved).toBe(false);
    expect(imped.out.livePilotStatus).toBe('INCONCLUSIVE');
    expect(imped.out.regressionSuiteStatus).toBe('PASSED');
    expect(imped.md).toContain('INCONCLUSIVE');
    expect(imped.md).not.toContain('CONFIRMED');

    // 8. Divergent runScheduleHash from Agent B
    const badSched = runCase((_, __, b) => {
      b.runScheduleHash = '0'.repeat(64);
    });
    expect(badSched.out.overallApproved).toBe(false);
    expect(badSched.out.integrity.issues.map((i) => i.kind)).toContain('SCHEDULE_HASH_MISMATCH');

    // 9. Tampered label after freeze
    const badLabel = runCase((_, __, ___, ____, d) => {
      d.cases[0].expectedClass = 'LEGITIMATE_STANDARD';
    });
    expect(badLabel.out.overallApproved).toBe(false);
    expect(badLabel.out.integrity.issues.map((i) => i.kind)).toContain('FROZEN_LABELS_TAMPERED');

    // 10. Tampered request payload hash on executed observation
    const badPayload = runCase((rows) => {
      rows[0].executedRequestHash = 'f'.repeat(64);
    });
    expect(badPayload.out.overallApproved).toBe(false);
    expect(badPayload.out.integrity.issues.map((i) => i.kind)).toContain('REQUEST_PAYLOAD_MISMATCH');

    // 11. Offline run (--skip-live) can pass regressionSuiteStatus while keeping livePilotStatus='SKIPPED'
    const offline = runCase(
      (_, __, b) => {
        b.track1LiveProduction = [];
      },
      { liveExplicitlySkipped: true },
    );
    expect(offline.out.regressionSuiteStatus).toBe('PASSED');
    expect(offline.out.livePilotStatus).toBe('SKIPPED');
    expect(offline.out.overallApproved).toBe(true);
    expect(offline.out.diversitySummary.uniqueStructuralRequests).toBe(42);
    expect(offline.out.diversitySummary.uniqueNormalizedRequests).toBe(41);
  });
});
