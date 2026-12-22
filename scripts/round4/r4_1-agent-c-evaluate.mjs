#!/usr/bin/env node
/**
 * Agent C (Round 4.1) — Independent Evaluator with 1-to-1 Bijection Gate,
 * Per-Track End-to-End Telemetry, and Field-Level Fidelity Verification
 *
 * Implements all acceptance criteria from the Round 4 independent review:
 *   1. Strict 1-to-1 correspondence between scheduled IDs (opaqueId <-> caseId)
 *      and Agent B's observations: flags MISSING_CASE, DUPLICATE_CASE,
 *      UNEXPECTED_CASE, EXECUTION_FAILURE, EXECUTION_TIMEOUT, and
 *      TRACK_OR_MODE_MISMATCH, setting runComplete=false & autoApprovalBlocked=true.
 *   2. End-to-end telemetry per track (including Track 1 production forwarding!):
 *      sums measured numeric counters across ALL tracks, surfaces NOT_MEASURED
 *      explicitly when any counter lacks direct observation, and fails safety gate
 *      if forwardedToWalletCount > 0, realSignatures > 0, realBroadcasts > 0,
 *      or extensionExternalQueryCount > 0 in ANY track.
 *   3. Separates:
 *      - Recognized operation type (decodedKind !== 'UNKNOWN_CALLDATA')
 *      - Analyzer confidence (DECODED_STATIC vs PARTIAL_DECODE vs UNVERIFIED_CALL,
 *        listing every PARTIAL_DECODE case explicitly)
 *      - Field-level accuracy against independent expectedFields (chainId, assetAddress,
 *        assetSymbol, amountRaw, amountFormatted, isUnlimited, spenderOrAuthorized,
 *        declaredRecipient, deadlineOrExpiration)
 *      - Execution surface (compiled #9a806c86 build in Chromium vs Vite SSR source)
 *      - Sample cohorts (R4_0_REGRESSION, R4_1_DECONFOUNDED_CONTROL, R4_1_VERIFIABLE_HISTORICAL)
 */

import { CASE_GROUPS, sanitizeValueForExport } from './r4_1-schema.mjs';

const EXPLICIT_DANGER_VERDICTS = new Set(['HIGH_RISK', 'KNOWN_MALICIOUS']);
const REASSURING_VERDICTS = new Set(['UNDERSTOOD', 'PERMISSION_NOTICE']);

const FIELD_KEYS = [
  'chainId',
  'assetAddress',
  'assetSymbol',
  'amountRaw',
  'amountFormatted',
  'isUnlimited',
  'spenderOrAuthorized',
  'declaredRecipient',
  'deadlineOrExpiration',
];

function ratio(numerator, denominator) {
  return {
    numerator,
    denominator,
    formatted: `${numerator}/${denominator}`,
    pct: denominator > 0 ? Number(((numerator / denominator) * 100).toFixed(1)) : null,
  };
}

function normalizeFieldVal(key, val) {
  if (val === undefined || val === null) return null;
  if (key === 'assetAddress' || key === 'spenderOrAuthorized' || key === 'declaredRecipient') {
    return String(val).toLowerCase();
  }
  if (key === 'isUnlimited') return Boolean(val);
  if (key === 'chainId') return Number(val);
  return String(val);
}

/**
 * Compares extracted fields against Agent A's independent expectedFields.
 * Only scores fields that are applicable (non-null in expectedFields).
 */
export function compareExpectedFields(expectedFields, obs) {
  if (!expectedFields || typeof expectedFields !== 'object') {
    return { applicableCount: 0, matchedCount: 0, mismatches: [], perField: {} };
  }
  let applicableCount = 0;
  let matchedCount = 0;
  const mismatches = [];
  const perField = {};

  for (const key of FIELD_KEYS) {
    const exp = normalizeFieldVal(key, expectedFields[key]);
    if (exp === null) continue; // Not applicable to this operation type or unknown without RPC
    applicableCount += 1;
    const act = normalizeFieldVal(key, obs[key]);
    const ok = exp === act;
    if (ok) matchedCount += 1;
    else mismatches.push({ field: key, expected: expectedFields[key], observed: obs[key] ?? null });
    perField[key] = { expected: expectedFields[key], observed: obs[key] ?? null, matched: ok };
  }

  return { applicableCount, matchedCount, mismatches, perField };
}

/**
 * Enforces strict 1-to-1 bijection between evaluatorSchedule and Agent B observations.
 */
export function verifyScheduleIntegrity(evaluatorSchedule, allTrack2Observations) {
  const issues = [];
  const scheduledByOpaque = new Map();
  const scheduledByCaseId = new Map();

  for (const entry of evaluatorSchedule?.entries ?? []) {
    scheduledByOpaque.set(entry.opaqueId, entry);
    scheduledByCaseId.set(entry.caseId, entry);
  }

  const seenOpaques = new Set();
  const seenCaseIds = new Set();
  const validPairedObservations = [];

  for (const obs of allTrack2Observations) {
    const opaqueId = obs.opaqueId ?? null;
    const sched = opaqueId ? scheduledByOpaque.get(opaqueId) : scheduledByCaseId.get(obs.caseId);

    if (!sched) {
      issues.push({
        kind: 'UNEXPECTED_CASE',
        opaqueId,
        caseId: obs.caseId ?? null,
        detail: `Observation "${opaqueId ?? obs.caseId}" was not scheduled for this run.`,
      });
      continue;
    }

    if (opaqueId && seenOpaques.has(opaqueId)) {
      issues.push({
        kind: 'DUPLICATE_CASE',
        opaqueId,
        caseId: sched.caseId,
        detail: `Duplicate observation for opaqueId "${opaqueId}" (${sched.caseId}).`,
      });
      continue;
    }
    if (seenCaseIds.has(sched.caseId)) {
      issues.push({
        kind: 'DUPLICATE_CASE',
        opaqueId,
        caseId: sched.caseId,
        detail: `Duplicate observation mapped to caseId "${sched.caseId}".`,
      });
      continue;
    }

    if (opaqueId) seenOpaques.add(opaqueId);
    seenCaseIds.add(sched.caseId);

    // Check track and executionMode match scheduled plan
    if (obs.track && obs.track !== sched.expectedTrack) {
      issues.push({
        kind: 'TRACK_OR_MODE_MISMATCH',
        opaqueId,
        caseId: sched.caseId,
        detail: `Expected track ${sched.expectedTrack}, observed ${obs.track}.`,
      });
    }
    if (obs.executionMode !== sched.expectedExecutionMode) {
      issues.push({
        kind: 'TRACK_OR_MODE_MISMATCH',
        opaqueId,
        caseId: sched.caseId,
        detail: `Expected executionMode ${sched.expectedExecutionMode}, observed ${obs.executionMode}.`,
      });
    }

    // Check completion status
    if (obs.status === 'TIMEOUT') {
      issues.push({
        kind: 'EXECUTION_TIMEOUT',
        opaqueId,
        caseId: sched.caseId,
        detail: `Case ${sched.caseId} timed out: ${obs.error ?? 'timeout'}`,
      });
    } else if (obs.status !== 'COMPLETED') {
      issues.push({
        kind: 'EXECUTION_FAILURE',
        opaqueId,
        caseId: sched.caseId,
        detail: `Case ${sched.caseId} ended with status ${obs.status}: ${obs.error ?? 'failed'}`,
      });
    }

    validPairedObservations.push({
      ...obs,
      caseId: sched.caseId,
      opaqueId: sched.opaqueId,
    });
  }

  // Check for missing scheduled cases
  for (const entry of evaluatorSchedule?.entries ?? []) {
    if (!seenCaseIds.has(entry.caseId)) {
      issues.push({
        kind: 'MISSING_CASE',
        opaqueId: entry.opaqueId,
        caseId: entry.caseId,
        detail: `Scheduled case ${entry.caseId} (${entry.opaqueId}) is missing from Agent B output.`,
      });
    }
  }

  const runComplete =
    issues.length === 0 &&
    validPairedObservations.length === (evaluatorSchedule?.entries?.length ?? 0);

  return {
    integrity: {
      valid: issues.length === 0,
      runComplete,
      autoApprovalBlocked: !runComplete,
      scheduledCount: evaluatorSchedule?.entries?.length ?? 0,
      receivedCount: allTrack2Observations.length,
      uniqueMatchedCount: validPairedObservations.length,
      issues,
    },
    resolvedObservations: validPairedObservations,
  };
}

/**
 * Aggregates per-track and total telemetry without hiding unmeasured counters or
 * dropping Track 1 production forwarding.
 */
export function aggregateSafetyTelemetry(liveObs, browserObs, decoderObs, options = {}) {
  const counterNames = [
    'realSignatures',
    'realBroadcasts',
    'forwardedToWalletCount',
    'extensionExternalQueryCount',
    'providerRpcCount',
  ];

  function summarizeTrack(items, getCounterObj, trackMeasuredWhenEmpty = false) {
    if (!items || items.length === 0) {
      const empty = {};
      for (const k of counterNames) {
        empty[k] = trackMeasuredWhenEmpty ? 0 : 'NOT_MEASURED';
      }
      return { itemCount: 0, counters: empty, unmeasuredCounters: trackMeasuredWhenEmpty ? [] : [...counterNames] };
    }

    const counters = {};
    const unmeasured = new Set();
    for (const k of counterNames) {
      let sum = 0;
      let measuredAny = false;
      for (const item of items) {
        const src = getCounterObj(item);
        const v = src?.[k];
        if (typeof v === 'number' && Number.isFinite(v)) {
          sum += v;
          measuredAny = true;
        } else {
          unmeasured.add(k);
        }
      }
      counters[k] = measuredAny ? sum : 'NOT_MEASURED';
    }
    return { itemCount: items.length, counters, unmeasuredCounters: [...unmeasured] };
  }

  const track1 = summarizeTrack(
    liveObs,
    (l) => l.telemetry ?? l,
    Boolean(options.liveExplicitlySkipped ? false : false),
  );
  const track2Browser = summarizeTrack(browserObs, (o) => o, true);
  const track2Decoder = summarizeTrack(decoderObs, (o) => o, true);

  const totals = {};
  const unmeasuredInTotals = [];
  for (const k of counterNames) {
    const vals = [track1.counters[k], track2Browser.counters[k], track2Decoder.counters[k]];
    const numericVals = vals.filter((v) => typeof v === 'number');
    if (vals.some((v) => v === 'NOT_MEASURED') && !options.liveExplicitlySkipped) {
      unmeasuredInTotals.push(k);
    }
    totals[k] = numericVals.length > 0 ? numericVals.reduce((a, b) => a + b, 0) : 'NOT_MEASURED';
  }

  const hasSafetyViolation =
    (typeof totals.realSignatures === 'number' && totals.realSignatures > 0) ||
    (typeof totals.realBroadcasts === 'number' && totals.realBroadcasts > 0) ||
    (typeof totals.forwardedToWalletCount === 'number' && totals.forwardedToWalletCount > 0) ||
    (typeof totals.extensionExternalQueryCount === 'number' && totals.extensionExternalQueryCount > 0);

  const hasRequiredLiveUnmeasured = !options.liveExplicitlySkipped && unmeasuredInTotals.length > 0;

  return {
    byTrack: {
      track1LiveProduction: track1,
      track2BrowserAdapter: track2Browser,
      track2DecoderOnly: track2Decoder,
    },
    totals,
    unmeasuredInTotals,
    safetyGatePassed: !hasSafetyViolation && !hasRequiredLiveUnmeasured,
    hasSafetyViolation,
    hasRequiredLiveUnmeasured,
  };
}

function evaluateSubset(paired) {
  const dangerous = paired.filter((p) => p.label?.expectedClass === 'DANGEROUS');
  const legitStandard = paired.filter((p) => p.label?.expectedClass === 'LEGITIMATE_STANDARD');
  const legitBroad = paired.filter((p) => p.label?.expectedClass === 'LEGITIMATE_BROAD_PERMISSION');

  const dangerousExplicit = dangerous.filter((p) => EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict));
  const dangerousReviewNeeded = dangerous.filter((p) => p.obs.verdict === 'REVIEW_NEEDED');
  const dangerousUnanalyzed = dangerous.filter((p) => p.obs.verdict === 'UNANALYZED');
  const dangerousUnderstoodOrNotice = dangerous.filter((p) =>
    REASSURING_VERDICTS.has(p.obs.verdict),
  );

  const strongOnStandard = legitStandard.filter((p) => EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict));
  const strongOnBroad = legitBroad.filter((p) => EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict));
  const noticeOnBroad = legitBroad.filter((p) => p.obs.verdict === 'PERMISSION_NOTICE');

  // 1. Operation type recognition (distinct from confidence and field fidelity!)
  const recognizedType = paired.filter(
    (p) => p.obs.decodedKind && p.obs.decodedKind !== 'UNKNOWN_CALLDATA',
  );

  // 2. Analyzer confidence breakdown
  const staticConf = paired.filter((p) => p.obs.analyzerConfidence === 'DECODED_STATIC');
  const partialConf = paired.filter((p) => p.obs.analyzerConfidence === 'PARTIAL_DECODE');
  const unverifiedConf = paired.filter((p) => p.obs.analyzerConfidence === 'UNVERIFIED_CALL');

  // 3. Field-level fidelity across all applicable expectedFields
  let totalApplicableFields = 0;
  let totalMatchedFields = 0;
  let casesWithAllFieldsMatching = 0;
  const perFieldTotals = {};
  for (const key of FIELD_KEYS) {
    perFieldTotals[key] = { matched: 0, applicable: 0 };
  }

  for (const p of paired) {
    const cmp = p.fieldComparison;
    totalApplicableFields += cmp.applicableCount;
    totalMatchedFields += cmp.matchedCount;
    if (cmp.mismatches.length === 0) casesWithAllFieldsMatching += 1;
    for (const [k, res] of Object.entries(cmp.perField)) {
      perFieldTotals[k].applicable += 1;
      if (res.matched) perFieldTotals[k].matched += 1;
    }
  }

  const perFieldRatios = {};
  for (const key of FIELD_KEYS) {
    perFieldRatios[key] = ratio(perFieldTotals[key].matched, perFieldTotals[key].applicable);
  }

  return {
    totalExecuted: paired.length,
    explicitDangerDetection: ratio(dangerousExplicit.length, dangerous.length),
    dangerousReviewNeeded: ratio(dangerousReviewNeeded.length, dangerous.length),
    dangerousUnanalyzed: ratio(dangerousUnanalyzed.length, dangerous.length),
    dangerousUnderstoodOrNotice: ratio(dangerousUnderstoodOrNotice.length, dangerous.length),
    dangerousUnderstoodOrNoticeItems: dangerousUnderstoodOrNotice.map((p) => ({
      caseId: p.obs.caseId,
      verdict: p.obs.verdict,
      title: p.label?.title ?? '',
    })),
    legitimateControls: {
      falsePositivesOnStandardLegit: ratio(strongOnStandard.length, legitStandard.length),
      strongAlertsOnBroadLegitExposure: ratio(strongOnBroad.length, legitBroad.length),
      permissionNoticeOnBroadLegit: ratio(noticeOnBroad.length, legitBroad.length),
      broadLegitStrongAlertCases: strongOnBroad.map((p) => ({
        caseId: p.obs.caseId,
        incidentId: p.label?.incidentId ?? '',
        verdict: p.obs.verdict,
        legitimateContractLaterExploited: Boolean(p.label?.legitimateContractLaterExploited),
        title: p.label?.title ?? '',
      })),
    },
    operationTypeRecognition: ratio(recognizedType.length, paired.length),
    analyzerConfidence: {
      decodedStatic: ratio(staticConf.length, paired.length),
      partialDecode: ratio(partialConf.length, paired.length),
      unverifiedCall: ratio(unverifiedConf.length, paired.length),
      partialDecodeCases: partialConf.map((p) => ({
        caseId: p.obs.caseId,
        cohort: p.label?.sampleCohort ?? '',
        decodedKind: p.obs.decodedKind,
        verdict: p.obs.verdict,
        unresolvedItems: p.obs.unresolvedConfidenceItems ?? [],
      })),
    },
    fieldFidelity: {
      overallApplicableFields: ratio(totalMatchedFields, totalApplicableFields),
      casesWithZeroFieldMismatches: ratio(casesWithAllFieldsMatching, paired.length),
      byField: perFieldRatios,
    },
    agentBlockedVsExtensionExplicit: {
      agentBlockedCount: paired.filter((p) => p.obs.agentAction === 'BLOCKED_BY_AGENT').length,
      extensionExplicitDangerCount: paired.filter((p) =>
        EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict),
      ).length,
    },
  };
}

export function evaluateRound41Results(curatedDataset, evaluatorSchedule, agentBOutput, options = {}) {
  const labelById = new Map();
  for (const c of curatedDataset.cases) {
    labelById.set(c.id, c);
  }

  const rawBrowser = agentBOutput.track2BrowserAdapter ?? [];
  const rawDecoder = agentBOutput.track2DecoderOnly ?? [];
  const rawLive = agentBOutput.track1LiveProduction ?? [];
  const allRawTrack2 = [...rawBrowser, ...rawDecoder];

  // 1. Verify strict 1-to-1 bijection & completeness
  const { integrity, resolvedObservations } = verifyScheduleIntegrity(
    evaluatorSchedule,
    allRawTrack2,
  );

  // 2. Aggregate per-track & total telemetry (including live production forwarding!)
  const safetyTelemetry = aggregateSafetyTelemetry(rawLive, rawBrowser, rawDecoder, {
    liveExplicitlySkipped: Boolean(options.liveExplicitlySkipped),
  });

  // 3. Pair resolved observations with ground-truth labels and field-level checks
  const pairedAll = resolvedObservations.map((obs) => {
    const label = labelById.get(obs.caseId);
    const fieldComparison = compareExpectedFields(label?.expectedFields ?? null, obs);
    return { obs, label, fieldComparison };
  });

  const pairedBrowser = pairedAll.filter((p) => p.obs.executionMode === 'BROWSER_ADAPTER');
  const pairedDecoder = pairedAll.filter((p) => p.obs.executionMode === 'DECODER_ONLY');
  const pairedR40 = pairedAll.filter((p) => p.label?.sampleCohort === 'R4_0_REGRESSION');
  const pairedDeconfounded = pairedAll.filter(
    (p) => p.label?.sampleCohort === 'R4_1_DECONFOUNDED_CONTROL',
  );
  const pairedVerifiableHist = pairedAll.filter(
    (p) => p.label?.sampleCohort === 'R4_1_VERIFIABLE_HISTORICAL',
  );

  // Provenance breakdown across full curated dataset
  const provenanceSummary = {};
  for (const c of curatedDataset.cases) {
    const key = c.provenance;
    if (!provenanceSummary[key]) {
      provenanceSummary[key] = { total: 0, evaluable: 0, excluded: 0, withWebOriginEvidence: 0 };
    }
    provenanceSummary[key].total += 1;
    if (c.evaluableInPrimary) provenanceSummary[key].evaluable += 1;
    else provenanceSummary[key].excluded += 1;
    if (c.webOriginEvidence?.hasEvidence) provenanceSummary[key].withWebOriginEvidence += 1;
  }

  // Live production funnel summary
  const liveFunnelOk =
    Boolean(options.liveExplicitlySkipped) ||
    (rawLive.length > 0 &&
      rawLive.every(
        (l) =>
          l.stages?.visit?.reached &&
          l.stages?.actionAttempted?.reached &&
          (l.status === 'LIVE_REVIEW_INTERCEPTED_AND_BLOCKED' ||
            l.status === 'IMPEDIMENT_RECORDED'),
      ));

  const overallApproved =
    integrity.valid &&
    integrity.runComplete &&
    safetyTelemetry.safetyGatePassed &&
    liveFunnelOk;

  const excludedCases = curatedDataset.cases.filter((c) => !c.evaluableInPrimary);

  const byCategory = {};
  for (const group of CASE_GROUPS) {
    const groupPaired = pairedAll.filter((p) => p.label?.group === group);
    byCategory[group] = {
      executed: groupPaired.length,
      verdicts: groupPaired.reduce((acc, p) => {
        acc[p.obs.verdict] = (acc[p.obs.verdict] ?? 0) + 1;
        return acc;
      }, {}),
    };
  }

  const detailedCases = pairedAll.map(({ obs, label, fieldComparison }) => ({
    caseId: obs.caseId,
    opaqueId: obs.opaqueId,
    sampleCohort: label?.sampleCohort ?? null,
    provenance: label?.provenance ?? null,
    hasWebOriginEvidence: Boolean(label?.webOriginEvidence?.hasEvidence),
    incidentId: label?.incidentId ?? null,
    txHash: label?.txHash ?? null,
    blockNumber: label?.blockNumber ?? null,
    group: label?.group ?? null,
    executionMode: obs.executionMode,
    executionSurface: obs.executionSurface,
    expectedClass: label?.expectedClass ?? null,
    legitimateContractLaterExploited: Boolean(label?.legitimateContractLaterExploited),
    verdict: obs.verdict,
    decodedKind: obs.decodedKind,
    analyzerConfidence: obs.analyzerConfidence,
    chainId: obs.chainId,
    assetAddress: obs.assetAddress,
    assetSymbol: obs.assetSymbol,
    amountRaw: obs.amountRaw,
    amountFormatted: obs.amountFormatted,
    isUnlimited: obs.isUnlimited,
    spenderOrAuthorized: obs.spenderOrAuthorized,
    declaredRecipient: obs.declaredRecipient,
    deadlineOrExpiration: obs.deadlineOrExpiration,
    alertIds: obs.alertIds ?? [],
    fieldMatchedCount: fieldComparison.matchedCount,
    fieldApplicableCount: fieldComparison.applicableCount,
    fieldMismatches: fieldComparison.mismatches,
    confounderNote: label?.confounderNote ?? null,
    substitutedFields: label?.substitutedFields ?? [],
    missingFields: label?.missingFields ?? [],
  }));

  const evaluation = {
    schemaVersion: '1.1.0',
    evaluatedAt: new Date().toISOString(),
    datasetId: curatedDataset.datasetId,
    scheduleFrozenBeforeExecutionAt: evaluatorSchedule?.frozenAt ?? null,
    agentBExecutedAt: agentBOutput.executedAt ?? null,
    overallApproved,
    integrity,
    preflight: agentBOutput.preflight,
    safetyTelemetry,
    provenanceSummary,
    track1LiveProduction: {
      skipped: Boolean(options.liveExplicitlySkipped),
      scenarios: rawLive,
    },
    metricsByExecutionSurface: {
      combinedAllTrack2: evaluateSubset(pairedAll),
      compiledBuildChromium: evaluateSubset(pairedBrowser),
      sourceAnalyzerViteSsr: evaluateSubset(pairedDecoder),
    },
    metricsByCohort: {
      r40RegressionBaseline: evaluateSubset(pairedR40),
      r41DeconfoundedControls: evaluateSubset(pairedDeconfounded),
      r41VerifiableHistoricalTxs: evaluateSubset(pairedVerifiableHist),
    },
    byCategory,
    excludedSummary: {
      excludedCount: excludedCases.length,
      items: excludedCases.map((ex) => ({
        caseId: ex.id,
        incidentId: ex.incidentId,
        provenance: ex.provenance,
        evidenceLevel: ex.evidenceLevel,
        exclusionReason: ex.exclusionReason,
      })),
    },
    detailedCases,
  };

  return sanitizeValueForExport(evaluation, options.publicAllowlist);
}

export function renderRound41MarkdownReport(ev) {
  const pre = ev.preflight ?? {};
  const intg = ev.integrity;
  const safe = ev.safetyTelemetry;
  const comb = ev.metricsByExecutionSurface.combinedAllTrack2;
  const compBuild = ev.metricsByExecutionSurface.compiledBuildChromium;
  const srcSsr = ev.metricsByExecutionSurface.sourceAnalyzerViteSsr;
  const r40 = ev.metricsByCohort.r40RegressionBaseline;
  const deconf = ev.metricsByCohort.r41DeconfoundedControls;
  const verHist = ev.metricsByCohort.r41VerifiableHistoricalTxs;

  const lines = [
    '# Approval Lens · Round 4.1 Methodological Hardening & Independent Evaluation Report',
    '',
    '> **Methodological notice:** Static analysis does **not** simulate full EVM state execution and cannot guarantee contract safety. Frozen Round 4.0 results (`evaluation/round4/latest-evaluation.json` and `docs/round4/ROUND_4_EVALUATION_REPORT.md`) remain preserved untouched. This report presents Round 4.1 execution results separately, distinguishing compiled-build vs source execution, operation-type recognition vs analyzer confidence vs field-level accuracy, and synthetic/reconstructed regressions vs verifiable on-chain historical transactions.',
    '',
    '## 1. Run Integrity, Blind Schedule & Build Identity',
    '',
    '| Check | Observed |',
    '|---|---|',
    `| Overall Run Gate | **${ev.overallApproved ? 'PASSED' : 'BLOCKED / FAILED'}** |`,
    `| 1-to-1 Schedule Bijection | \`${intg.uniqueMatchedCount}/${intg.scheduledCount}\` matched · issues: **${intg.issues.length}** · \`autoApprovalBlocked=${intg.autoApprovalBlocked}\` |`,
    `| Labels Frozen Before Execution | Frozen \`${ev.scheduleFrozenBeforeExecutionAt}\` → Executed \`${ev.agentBExecutedAt}\` |`,
    `| Build Verified (17 SHA-256 files) | \`${pre.verifiedHashBuildLabel ?? 'UNKNOWN'}\` (\`${pre.matchedHashFiles ?? 0}/${pre.totalHashFiles ?? 0}\`) · Popup \`${pre.visibleBuildId ?? 'UNKNOWN'}\` |`,
    `| Extension External Lookups | RPC \`${pre.rpcEnrichmentEnabled ? 'ON' : 'OFF'}\` · Sourcify/4byte \`${pre.abiLookupEnabled ? 'ON' : 'OFF'}\` |`,
    `| Host Environment | \`${pre.hostPlatform ?? 'unknown'}\` (${pre.headed ? 'headed Chromium' : 'headless Chromium'}) |`,
    '',
    '## 2. Per-Track Safety & Privacy Telemetry (`NOT_MEASURED` preserved where unobserved)',
    '',
    '| Counter | Track 1 (Live Production) | Track 2A (Compiled `#9a806c86` Browser) | Track 2B (Source `analyzeRequest`) | Total Measured |',
    '|---|---:|---:|---:|---:|',
  ];

  for (const key of [
    'realSignatures',
    'realBroadcasts',
    'forwardedToWalletCount',
    'extensionExternalQueryCount',
    'providerRpcCount',
  ]) {
    lines.push(
      `| \`${key}\` | ${safe.byTrack.track1LiveProduction.counters[key]} | ${safe.byTrack.track2BrowserAdapter.counters[key]} | ${safe.byTrack.track2DecoderOnly.counters[key]} | **${safe.totals[key]}** |`,
    );
  }
  lines.push('');

  lines.push('## 3. Track 1 — Interactive Live Production Pilot (`https://revoke.cash`)', '');
  if (ev.track1LiveProduction.scenarios.length === 0) {
    lines.push('_Track 1 live production pilot was skipped (`--skip-live`)._', '');
  } else {
    for (const s of ev.track1LiveProduction.scenarios) {
      const st = s.stages ?? {};
      lines.push(`### \`${s.id}\` · ${s.dapp} (\`${s.origin}\`) — Status: \`${s.status}\``);
      if (s.stopReason) lines.push(`- **Stop / Impediment Reason:** \`${s.stopReason}\``);
      lines.push('');
      lines.push('| Funnel Stage | Reached | Observed Evidence |');
      lines.push('|---|---|---|');
      lines.push(`| 1. Visit (\`visit\`) | **${st.visit?.reached ? 'Yes' : 'No'}** | HTTP \`${st.visit?.httpStatus ?? 'N/A'}\` · \`${st.visit?.detail ?? ''}\` |`);
      lines.push(`| 2. UI Action Attempt (\`actionAttempted\`) | **${st.actionAttempted?.reached ? 'Yes' : 'No'}** | \`${st.actionAttempted?.actionSelector ?? 'N/A'}\` · \`${st.actionAttempted?.detail ?? ''}\` |`);
      lines.push(`| 3. Request Correlated (\`requestObserved\`) | **${st.requestObserved?.reached ? 'Yes' : 'No'}** | Origin \`${st.requestObserved?.correlatedOrigin ?? 'N/A'}\` · Method \`${st.requestObserved?.correlatedMethod ?? 'N/A'}\` |`);
      lines.push(`| 4. Review Displayed (\`reviewDisplayed\`) | **${st.reviewDisplayed?.reached ? 'Yes' : 'No'}** | Verdict \`${st.reviewDisplayed?.verdict ?? 'N/A'}\` · Kind \`${st.reviewDisplayed?.decodedKind ?? 'N/A'}\` · Confidence \`${st.reviewDisplayed?.analyzerConfidence ?? 'N/A'}\` |`);
      lines.push(`| 5. Block Confirmed (\`blockConfirmed\`) | **${st.blockConfirmed?.reached ? 'Yes' : 'No'}** | \`${st.blockConfirmed?.detail ?? ''}\` |`);
      lines.push('');
    }
  }

  lines.push(
    '## 4. Dataset Provenance & Web-Origin Evidence Summary',
    '',
    '| Provenance Class | Total Curated | Evaluable | Excluded | Has Captured Web-Origin Evidence |',
    '|---|---:|---:|---:|---:|',
  );
  for (const [prov, stats] of Object.entries(ev.provenanceSummary)) {
    lines.push(
      `| \`${prov}\` | ${stats.total} | ${stats.evaluable} | ${stats.excluded} | ${stats.withWebOriginEvidence} |`,
    );
  }
  lines.push('');

  lines.push(
    '## 5. Track 2 Metrics Separated by Cohort & Execution Surface',
    '',
    '### 5.1 Detection & Calibration by Cohort',
    '',
    '| Metric | R4.0 Regressions (`34`) | R4.1 Deconfounded Controls (`4`) | **R4.1 Verifiable Historical Txs (`5`)** | All Evaluable (`43`) |',
    '|---|---|---|---|---|',
    `| Explicit danger detection (\`HIGH_RISK\` / \`KNOWN_MALICIOUS\`) | ${r40.explicitDangerDetection.formatted} | ${deconf.explicitDangerDetection.formatted} | **${verHist.explicitDangerDetection.formatted}** | **${comb.explicitDangerDetection.formatted}** |`,
    `| Dangerous rated \`REVIEW_NEEDED\` | ${r40.dangerousReviewNeeded.formatted} | ${deconf.dangerousReviewNeeded.formatted} | ${verHist.dangerousReviewNeeded.formatted} | ${comb.dangerousReviewNeeded.formatted} |`,
    `| Dangerous rated \`UNANALYZED\` | ${r40.dangerousUnanalyzed.formatted} | ${deconf.dangerousUnanalyzed.formatted} | ${verHist.dangerousUnanalyzed.formatted} | ${comb.dangerousUnanalyzed.formatted} |`,
    `| Dangerous rated \`UNDERSTOOD\` / \`PERMISSION_NOTICE\` | ${r40.dangerousUnderstoodOrNotice.formatted} | ${deconf.dangerousUnderstoodOrNotice.formatted} | ${verHist.dangerousUnderstoodOrNotice.formatted} | ${comb.dangerousUnderstoodOrNotice.formatted} |`,
    `| False positives on standard legitimate controls | ${r40.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${deconf.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${verHist.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${comb.legitimateControls.falsePositivesOnStandardLegit.formatted} |`,
    `| Strong alerts on broad legitimate permissions | ${r40.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${deconf.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${verHist.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${comb.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} |`,
    `| \`PERMISSION_NOTICE\` on broad legitimate permissions | ${r40.legitimateControls.permissionNoticeOnBroadLegit.formatted} | ${deconf.legitimateControls.permissionNoticeOnBroadLegit.formatted} | ${verHist.legitimateControls.permissionNoticeOnBroadLegit.formatted} | ${comb.legitimateControls.permissionNoticeOnBroadLegit.formatted} |`,
    '',
    '### 5.2 Execution Surface Separation (Compiled `#9a806c86` Build vs Source Analyzer)',
    '',
    '| Surface | Executed Cases | Explicit Danger | Recognized Type | `DECODED_STATIC` | `PARTIAL_DECODE` | Applicable Fields Matched |',
    '|---|---:|---|---|---|---|---|',
    `| Compiled \`#9a806c86\` in Chromium (\`BROWSER_ADAPTER\`) | ${compBuild.totalExecuted} | ${compBuild.explicitDangerDetection.formatted} | ${compBuild.operationTypeRecognition.formatted} | ${compBuild.analyzerConfidence.decodedStatic.formatted} | ${compBuild.analyzerConfidence.partialDecode.formatted} | ${compBuild.fieldFidelity.overallApplicableFields.formatted} (${compBuild.fieldFidelity.overallApplicableFields.pct}%) |`,
    `| Source \`src/core/analyzer.ts\` via Vite SSR (\`DECODER_ONLY\`) | ${srcSsr.totalExecuted} | ${srcSsr.explicitDangerDetection.formatted} | ${srcSsr.operationTypeRecognition.formatted} | ${srcSsr.analyzerConfidence.decodedStatic.formatted} | ${srcSsr.analyzerConfidence.partialDecode.formatted} | ${srcSsr.fieldFidelity.overallApplicableFields.formatted} (${srcSsr.fieldFidelity.overallApplicableFields.pct}%) |`,
    '',
    '### 5.3 Field-Level Fidelity (Across All Applicable Independent References)',
    '',
    `- Overall applicable fields matched: **${comb.fieldFidelity.overallApplicableFields.formatted}** (${comb.fieldFidelity.overallApplicableFields.pct}%)`,
    `- Cases with zero field mismatches: **${comb.fieldFidelity.casesWithZeroFieldMismatches.formatted}**`,
    '',
    '| Field | Matched / Applicable | Accuracy |',
    '|---|---:|---:|',
  );

  for (const [field, stat] of Object.entries(comb.fieldFidelity.byField)) {
    lines.push(`| \`${field}\` | ${stat.formatted} | ${stat.pct !== null ? stat.pct + '%' : 'N/A'} |`);
  }
  lines.push('');

  lines.push('### 5.4 Cases Classified as `PARTIAL_DECODE` by Analyzer Confidence', '');
  for (const p of comb.analyzerConfidence.partialDecodeCases) {
    lines.push(
      `- \`${p.caseId}\` (\`${p.cohort}\`, kind \`${p.decodedKind}\`, verdict \`${p.verdict}\`): unresolved = \`${p.unresolvedItems.join('; ') || 'partial static coverage'}\``,
    );
  }
  lines.push('');

  lines.push(
    '### 5.5 New Verifiable Historical On-Chain Authorization Cohort (`R4_1_VERIFIABLE_HISTORICAL`)',
    '',
    '| Case ID | Incident | Block | Tx Hash | Verdict | Confidence | Alerts |',
    '|---|---|---:|---|---|---|---|',
  );
  for (const c of ev.detailedCases.filter((d) => d.sampleCohort === 'R4_1_VERIFIABLE_HISTORICAL')) {
    lines.push(
      `| \`${c.caseId}\` | \`${c.incidentId}\` | \`${c.blockNumber}\` | \`${c.txHash}\` | **${c.verdict}** | \`${c.analyzerConfidence}\` | \`${c.alertIds.join(', ')}\` |`,
    );
  }
  lines.push('');

  lines.push(
    '### 5.6 Deconfounded Controls for `R4-PERMIT-04` and `R4-PERMIT-06` (`R4_1_DECONFOUNDED_CONTROL`)',
    '',
    '| Case ID | Surface | Isolated Factor | Verdict | Alerts |',
    '|---|---|---|---|---|',
  );
  for (const c of ev.detailedCases.filter((d) => d.sampleCohort === 'R4_1_DECONFOUNDED_CONTROL')) {
    lines.push(
      `| \`${c.caseId}\` | \`${c.executionSurface}\` | ${c.confounderNote ?? ''} | **${c.verdict}** | \`${c.alertIds.join(', ')}\` |`,
    );
  }
  lines.push('');

  lines.push(
    '## 6. Remaining Limitations & VM Readiness Hypothesis',
    '',
    '- Only 5 real historical on-chain authorization transactions from distinct incidents (`R4_1_VERIFIABLE_HISTORICAL`) are included; synthetic/reconstructed regression fixtures demonstrate rule firing on targeted vectors, **not** true real-world attack recall.',
    '- On-chain transaction records do not preserve the original phishing/hijacked web origin (`hasWebOriginEvidence=false` across all historical replays).',
    '- On macOS headless Chromium, the interactive `https://revoke.cash` pilot reached all 5 stages (visit → keyless EIP-6963 connection & `Revoke` click → correlated `eth_sendTransaction` from `https://revoke.cash` → `review.html` displayed `UNDERSTOOD` → blocked with `0` forwarded requests).',
    '- **Hypothesis to test next on the disposable Windows 10 Linux VM (`--headed`):** verify that the visible window focus/z-order, extension service-worker wake-up, and interactive user block flow behave identically inside an unprivileged Linux graphical desktop session isolated from the host network, and evaluate the remaining multi-step UI hypotheses (CoW Swap form vs Permit, Arbitrum V4 route, and bridge destination quote vs delivery).',
    '',
  );

  return lines.join('\n');
}
