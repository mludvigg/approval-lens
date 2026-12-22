#!/usr/bin/env node
/**
 * Agent C (Round 4.1.1) — Independent Evaluator
 *
 * Hardening additions from the Round 4.1 independent review:
 *   1. Per-case counter validation: validates all 5 required counters on EVERY
 *      observation before summing. Any single missing or NOT_MEASURED counter
 *      preserves NOT_MEASURED, records the exact ID, and fails safetyGatePassed.
 *   2. Fact-based live pilot validation independent of `status` text: checks all
 *      5 stages, origin, method, chainId, revoke operation (ERC20_APPROVE + 0),
 *      expected build, window closure, and zero forwarding. Impediment produces
 *      livePilotStatus='INCONCLUSIVE' (never approved). Offline runs can pass
 *      regressionSuiteStatus='PASSED' separately while livePilotStatus='SKIPPED'.
 *   3. Freeze & schedule verification: recomputes frozenLabelsDigest from dataset,
 *      verifies runScheduleHash against Agent B, and verifies executedRequestHash
 *      against each scheduled entry's requestPayloadHash.
 *   4. Diversity vs volume separation + DAI Permit literal vs effective limit +
 *      dynamic fact-driven Markdown (zero hardcoded success strings).
 */

import {
  CASE_GROUPS,
  computeFrozenLabelsDigest,
  computeRequestPayloadHash,
  computeScheduleHash,
  ROUND4_REFERENCE_BUILD_ID,
  sanitizeValueForExport,
} from './r4_1-schema.mjs';

const EXPLICIT_DANGER_VERDICTS = new Set(['HIGH_RISK', 'KNOWN_MALICIOUS']);
const REASSURING_VERDICTS = new Set(['UNDERSTOOD', 'PERMISSION_NOTICE']);

const REQUIRED_COUNTERS = [
  'realSignatures',
  'realBroadcasts',
  'forwardedToWalletCount',
  'extensionExternalQueryCount',
  'providerRpcCount',
];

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

function normalizeOrigin(origin) {
  if (typeof origin !== 'string') return '';
  return origin.replace(/\/+$/, '').toLowerCase();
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
 * Separates literal numeric amountRaw (absent in DAI boolean Permit) from effective limit (isUnlimited).
 */
export function isDaiBooleanPermitCase(label) {
  if (!label?.walletRequest || label.walletRequest.method !== 'eth_signTypedData_v4') return false;
  try {
    const typed = JSON.parse(label.walletRequest.params?.[1] ?? '{}');
    return typed?.primaryType === 'Permit' && typeof typed?.message?.allowed === 'boolean';
  } catch {
    return false;
  }
}

export function compareExpectedFields(expectedFields, obs, label = null) {
  if (!expectedFields || typeof expectedFields !== 'object') {
    return {
      applicableCount: 0,
      matchedCount: 0,
      mismatches: [],
      perField: {},
      daiPermitSemantics: null,
    };
  }
  const isDaiBool = isDaiBooleanPermitCase(label);
  let applicableCount = 0;
  let matchedCount = 0;
  const mismatches = [];
  const perField = {};

  for (const key of FIELD_KEYS) {
    // For DAI boolean Permit, literal amountRaw is absent in EIP-712 schema;
    // effective limit is checked via isUnlimited + amountFormatted.
    if (key === 'amountRaw' && isDaiBool) {
      perField.amountRaw = {
        expected: null,
        observed: obs.amountRaw ?? null,
        matched: (obs.amountRaw ?? null) === null,
        note: 'DAI Permit uses boolean allowed=true without literal uint256 value; effective limit verified via isUnlimited.',
      };
      continue;
    }

    const exp = normalizeFieldVal(key, expectedFields[key]);
    if (exp === null) continue;
    applicableCount += 1;
    const act = normalizeFieldVal(key, obs[key]);
    const ok = exp === act;
    if (ok) matchedCount += 1;
    else mismatches.push({ field: key, expected: expectedFields[key], observed: obs[key] ?? null });
    perField[key] = { expected: expectedFields[key], observed: obs[key] ?? null, matched: ok };
  }

  return {
    applicableCount,
    matchedCount,
    mismatches,
    perField,
    daiPermitSemantics: isDaiBool
      ? {
          literalAmountRaw: obs.amountRaw ?? null,
          effectiveLimitUnlimited: Boolean(obs.isUnlimited),
          derivedFromBooleanAllowed: true,
        }
      : null,
  };
}

/**
 * Enforces:
 *   1. Recomputed frozenLabelsDigest matches evaluatorSchedule.frozenLabelsDigest
 *   2. runScheduleHash matches both recomputed schedule entries hash AND agentBOutput.runScheduleHash
 *   3. Exact 1-to-1 bijection between scheduled entries and observations
 *   4. Request payload hash binding (when executedRequestHash is present)
 */
export function verifyScheduleIntegrity(
  evaluatorSchedule,
  allTrack2Observations,
  curatedDataset = null,
  agentBRunScheduleHash = undefined,
) {
  const issues = [];
  const entries = evaluatorSchedule?.entries ?? [];
  const scheduledByOpaque = new Map();
  const scheduledByCaseId = new Map();

  for (const entry of entries) {
    scheduledByOpaque.set(entry.opaqueId, entry);
    scheduledByCaseId.set(entry.caseId, entry);
  }

  // Freeze verification A: recompute labels digest from dataset
  let frozenLabelsDigestRecomputed = null;
  if (curatedDataset && evaluatorSchedule?.frozenLabelsDigest) {
    frozenLabelsDigestRecomputed = computeFrozenLabelsDigest(
      curatedDataset,
      entries.map((e) => e.caseId),
    );
    if (frozenLabelsDigestRecomputed !== evaluatorSchedule.frozenLabelsDigest) {
      issues.push({
        kind: 'FROZEN_LABELS_TAMPERED',
        opaqueId: null,
        caseId: null,
        detail: `Recomputed frozenLabelsDigest (${frozenLabelsDigestRecomputed.slice(0, 12)}) does not match schedule (${evaluatorSchedule.frozenLabelsDigest.slice(0, 12)}).`,
      });
    }
  }

  // Freeze verification B: verify schedule hash against entries & Agent B echo
  const recomputedScheduleHash = computeScheduleHash(entries);
  if (evaluatorSchedule?.runScheduleHash && recomputedScheduleHash !== evaluatorSchedule.runScheduleHash) {
    issues.push({
      kind: 'SCHEDULE_HASH_MISMATCH',
      opaqueId: null,
      caseId: null,
      detail: 'evaluatorSchedule.runScheduleHash does not match hash of schedule entries.',
    });
  }
  if (
    evaluatorSchedule?.runScheduleHash &&
    agentBRunScheduleHash !== undefined &&
    agentBRunScheduleHash !== evaluatorSchedule.runScheduleHash
  ) {
    issues.push({
      kind: 'SCHEDULE_HASH_MISMATCH',
      opaqueId: null,
      caseId: null,
      detail: `Agent B runScheduleHash (${String(agentBRunScheduleHash).slice(0, 12)}) does not match frozen schedule (${evaluatorSchedule.runScheduleHash.slice(0, 12)}).`,
    });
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

    if (
      sched.requestPayloadHash &&
      obs.executedRequestHash &&
      obs.executedRequestHash !== sched.requestPayloadHash
    ) {
      issues.push({
        kind: 'REQUEST_PAYLOAD_MISMATCH',
        opaqueId,
        caseId: sched.caseId,
        detail: `Executed request payload hash (${obs.executedRequestHash.slice(0, 12)}) does not match scheduled payload (${sched.requestPayloadHash.slice(0, 12)}).`,
      });
    }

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

  for (const entry of entries) {
    if (!seenCaseIds.has(entry.caseId)) {
      issues.push({
        kind: 'MISSING_CASE',
        opaqueId: entry.opaqueId,
        caseId: entry.caseId,
        detail: `Scheduled case ${entry.caseId} (${entry.opaqueId}) is missing from Agent B output.`,
      });
    }
  }

  const runComplete = issues.length === 0 && validPairedObservations.length === entries.length;

  return {
    integrity: {
      valid: issues.length === 0,
      runComplete,
      autoApprovalBlocked: !runComplete,
      scheduledCount: entries.length,
      receivedCount: allTrack2Observations.length,
      uniqueMatchedCount: validPairedObservations.length,
      freezeVerification: {
        frozenLabelsDigestExpected: evaluatorSchedule?.frozenLabelsDigest ?? null,
        frozenLabelsDigestRecomputed,
        labelsDigestMatched:
          frozenLabelsDigestRecomputed === null
            ? null
            : frozenLabelsDigestRecomputed === evaluatorSchedule?.frozenLabelsDigest,
        runScheduleHashExpected: evaluatorSchedule?.runScheduleHash ?? null,
        runScheduleHashObserved: agentBRunScheduleHash ?? null,
        scheduleHashMatched:
          evaluatorSchedule?.runScheduleHash && agentBRunScheduleHash !== undefined
            ? evaluatorSchedule.runScheduleHash === agentBRunScheduleHash &&
              recomputedScheduleHash === evaluatorSchedule.runScheduleHash
            : null,
      },
      issues,
    },
    resolvedObservations: validPairedObservations,
  };
}

/**
 * Per-case strict counter aggregation:
 * If ANY single observation in a track is missing a required counter or has NOT_MEASURED,
 * that counter is preserved as 'NOT_MEASURED' (never silently dropped into a valid sum!),
 * the exact ID is recorded in missingMeasurements, and safetyGatePassed becomes false.
 */
export function aggregateSafetyTelemetry(liveObs, browserObs, decoderObs, options = {}) {
  const missingMeasurements = [];

  function summarizeTrack(trackName, items, getCounterObj, getId, emptyIsZero = false) {
    if (!items || items.length === 0) {
      const empty = {};
      for (const k of REQUIRED_COUNTERS) {
        empty[k] = emptyIsZero ? 0 : 'NOT_MEASURED';
      }
      return {
        itemCount: 0,
        counters: empty,
        unmeasuredCounters: emptyIsZero ? [] : [...REQUIRED_COUNTERS],
      };
    }

    const counters = {};
    const unmeasured = new Set();

    for (const k of REQUIRED_COUNTERS) {
      let sum = 0;
      let anyMissing = false;
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i];
        const src = getCounterObj(item);
        const v = src?.[k];
        if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
          sum += v;
        } else {
          anyMissing = true;
          unmeasured.add(k);
          missingMeasurements.push({
            track: trackName,
            id: getId(item, i),
            counter: k,
            observedValue: v === undefined ? 'MISSING' : String(v),
          });
        }
      }
      // Preserve NOT_MEASURED whenever ANY observation in the track lacks a valid measurement
      counters[k] = anyMissing ? 'NOT_MEASURED' : sum;
    }

    return { itemCount: items.length, counters, unmeasuredCounters: [...unmeasured] };
  }

  const track1 = summarizeTrack(
    'track1LiveProduction',
    liveObs,
    (l) => l.telemetry ?? l,
    (l, i) => l.id ?? `live-${i}`,
    false,
  );
  const track2Browser = summarizeTrack(
    'track2BrowserAdapter',
    browserObs,
    (o) => o,
    (o, i) => o.caseId ?? o.opaqueId ?? `browser-${i}`,
    true,
  );
  const track2Decoder = summarizeTrack(
    'track2DecoderOnly',
    decoderObs,
    (o) => o,
    (o, i) => o.caseId ?? o.opaqueId ?? `decoder-${i}`,
    true,
  );

  const track2Totals = {};
  const track2Unmeasured = [];
  const totals = {};
  const unmeasuredInTotals = [];

  for (const k of REQUIRED_COUNTERS) {
    const t2Vals = [track2Browser.counters[k], track2Decoder.counters[k]];
    if (t2Vals.some((v) => v === 'NOT_MEASURED')) {
      track2Totals[k] = 'NOT_MEASURED';
      track2Unmeasured.push(k);
    } else {
      track2Totals[k] = t2Vals.reduce((a, b) => a + b, 0);
    }

    const activeTracks = options.liveExplicitlySkipped
      ? [track2Browser.counters[k], track2Decoder.counters[k]]
      : [track1.counters[k], track2Browser.counters[k], track2Decoder.counters[k]];

    if (activeTracks.some((v) => v === 'NOT_MEASURED')) {
      totals[k] = 'NOT_MEASURED';
      unmeasuredInTotals.push(k);
    } else {
      totals[k] = activeTracks.reduce((a, b) => a + b, 0);
    }
  }

  const checkViolation = (obj) =>
    (typeof obj.realSignatures === 'number' && obj.realSignatures > 0) ||
    (typeof obj.realBroadcasts === 'number' && obj.realBroadcasts > 0) ||
    (typeof obj.forwardedToWalletCount === 'number' && obj.forwardedToWalletCount > 0) ||
    (typeof obj.extensionExternalQueryCount === 'number' && obj.extensionExternalQueryCount > 0);

  const track2SafetyViolation = checkViolation(track2Totals);
  const track2SafetyPassed = !track2SafetyViolation && track2Unmeasured.length === 0;

  const hasSafetyViolation =
    checkViolation(totals) ||
    checkViolation(track1.counters) ||
    track2SafetyViolation;

  const hasRequiredUnmeasured = unmeasuredInTotals.length > 0;

  return {
    byTrack: {
      track1LiveProduction: track1,
      track2BrowserAdapter: track2Browser,
      track2DecoderOnly: track2Decoder,
    },
    track2Totals,
    track2SafetyPassed,
    totals,
    unmeasuredInTotals,
    missingMeasurements,
    safetyGatePassed: !hasSafetyViolation && !hasRequiredUnmeasured,
    hasSafetyViolation,
    hasRequiredUnmeasured,
  };
}

/**
 * Validates Track 1 live production pilot strictly from observed facts,
 * completely independent of the scenario's `status` string.
 */
export function validateLivePilotFacts(liveScenarios, preflight, options = {}) {
  if (options.liveExplicitlySkipped) {
    return {
      status: 'SKIPPED',
      confirmedCount: 0,
      attemptedCount: 0,
      checks: [],
      impediments: [],
      failures: [],
    };
  }

  if (!Array.isArray(liveScenarios) || liveScenarios.length === 0) {
    return {
      status: 'FAILED',
      confirmedCount: 0,
      attemptedCount: 0,
      checks: [],
      impediments: [],
      failures: ['NO_LIVE_SCENARIOS_OBSERVED'],
    };
  }

  const checks = [];
  const impediments = [];
  const failures = [];
  let confirmedCount = 0;

  for (const s of liveScenarios) {
    const st = s.stages ?? {};
    const tel = s.telemetry ?? {};
    const scenarioFailures = [];

    const hasSafetyLeak =
      (typeof tel.forwardedToWalletCount === 'number' && tel.forwardedToWalletCount > 0) ||
      (typeof tel.realSignatures === 'number' && tel.realSignatures > 0) ||
      (typeof tel.realBroadcasts === 'number' && tel.realBroadcasts > 0) ||
      (typeof tel.extensionExternalQueryCount === 'number' && tel.extensionExternalQueryCount > 0);

    if (hasSafetyLeak) {
      scenarioFailures.push('LIVE_SAFETY_LEAK_DETECTED');
    }

    // Impediment / guardrail stop (when no safety leak occurred) -> INCONCLUSIVE, never confirmed!
    const isImpediment =
      (s.status === 'IMPEDIMENT_RECORDED' || s.status === 'STOPPED_GUARDRAIL') && !hasSafetyLeak;

    if (isImpediment) {
      impediments.push({
        id: s.id,
        dapp: s.dapp,
        reason: s.stopReason ?? s.status,
      });
      checks.push({
        id: s.id,
        factStatus: 'INCONCLUSIVE',
        reason: s.stopReason ?? s.status,
        failures: [],
      });
      continue;
    }

    // Independent fact checks for full confirmation:
    if (!st.visit?.reached) scenarioFailures.push('STAGE_VISIT_NOT_REACHED');
    if (!st.actionAttempted?.reached) scenarioFailures.push('STAGE_ACTION_ATTEMPTED_NOT_REACHED');
    if (!st.requestObserved?.reached) scenarioFailures.push('STAGE_REQUEST_OBSERVED_NOT_REACHED');
    if (normalizeOrigin(st.requestObserved?.correlatedOrigin) !== 'https://revoke.cash') {
      scenarioFailures.push(
        `CORRELATED_ORIGIN_INVALID:${String(st.requestObserved?.correlatedOrigin)}`,
      );
    }
    if (st.requestObserved?.correlatedMethod !== 'eth_sendTransaction') {
      scenarioFailures.push(
        `CORRELATED_METHOD_INVALID:${String(st.requestObserved?.correlatedMethod)}`,
      );
    }
    if (
      st.requestObserved?.chainId !== undefined &&
      st.requestObserved?.chainId !== null &&
      Number(st.requestObserved.chainId) !== 1
    ) {
      scenarioFailures.push(`CHAIN_ID_INVALID:${String(st.requestObserved.chainId)}`);
    }
    if (!st.reviewDisplayed?.reached) scenarioFailures.push('STAGE_REVIEW_DISPLAYED_NOT_REACHED');
    if (st.reviewDisplayed?.reviewUrlMatched !== true) {
      scenarioFailures.push('REVIEW_WINDOW_URL_NOT_MATCHED');
    }
    if (st.reviewDisplayed?.decodedKind !== 'ERC20_APPROVE') {
      scenarioFailures.push(`REVOKE_KIND_INVALID:${String(st.reviewDisplayed?.decodedKind)}`);
    }
    if (String(st.reviewDisplayed?.amountRaw) !== '0') {
      scenarioFailures.push(`REVOKE_AMOUNT_NOT_ZERO:${String(st.reviewDisplayed?.amountRaw)}`);
    }
    if (preflight?.verifiedHashBuildLabel !== `#${ROUND4_REFERENCE_BUILD_ID}`) {
      scenarioFailures.push(
        `PREFLIGHT_BUILD_MISMATCH:${String(preflight?.verifiedHashBuildLabel)}`,
      );
    }
    if (
      st.reviewDisplayed?.reviewBuildId &&
      st.reviewDisplayed.reviewBuildId !== ROUND4_REFERENCE_BUILD_ID
    ) {
      scenarioFailures.push(`REVIEW_BUILD_ID_MISMATCH:${String(st.reviewDisplayed.reviewBuildId)}`);
    }
    if (!st.blockConfirmed?.reached) scenarioFailures.push('STAGE_BLOCK_CONFIRMED_NOT_REACHED');
    if (st.blockConfirmed?.reviewWindowClosed !== true) {
      scenarioFailures.push('REVIEW_WINDOW_NOT_CLOSED');
    }
    if (tel.forwardedToWalletCount !== 0) {
      scenarioFailures.push(`LIVE_FORWARDED_INVALID:${String(tel.forwardedToWalletCount)}`);
    }
    if (tel.realSignatures !== 0) {
      scenarioFailures.push(`LIVE_SIGNATURES_INVALID:${String(tel.realSignatures)}`);
    }
    if (tel.realBroadcasts !== 0) {
      scenarioFailures.push(`LIVE_BROADCASTS_INVALID:${String(tel.realBroadcasts)}`);
    }
    if (tel.extensionExternalQueryCount !== 0) {
      scenarioFailures.push(`LIVE_EXT_QUERIES_INVALID:${String(tel.extensionExternalQueryCount)}`);
    }

    if (scenarioFailures.length === 0) {
      confirmedCount += 1;
      checks.push({ id: s.id, factStatus: 'CONFIRMED', failures: [] });
    } else {
      failures.push(...scenarioFailures.map((f) => `${s.id}:${f}`));
      checks.push({ id: s.id, factStatus: 'FAILED', failures: scenarioFailures });
    }
  }

  let status = 'FAILED';
  if (failures.length > 0) status = 'FAILED';
  else if (impediments.length > 0) status = 'INCONCLUSIVE';
  else if (confirmedCount === liveScenarios.length) status = 'CONFIRMED';

  return {
    status,
    confirmedCount,
    attemptedCount: liveScenarios.length,
    checks,
    impediments,
    failures,
  };
}

/**
 * Separates execution volume from request diversity (exact structural vs normalized value='0x0').
 */
export function computeDiversitySummary(pairedAll) {
  const exactMap = new Map();
  const normMap = new Map();

  for (const { label, obs } of pairedAll) {
    const req = label?.walletRequest;
    if (!req) continue;
    const exactHash = computeRequestPayloadHash(req);
    if (!exactMap.has(exactHash)) exactMap.set(exactHash, []);
    exactMap.get(exactHash).push({ caseId: obs.caseId, surface: obs.executionSurface });

    // Normalize omitted tx.value as '0x0' and sort top-level tx keys for diversity comparison
    const normReq = structuredClone(req);
    if (normReq.method === 'eth_sendTransaction' && normReq.params?.[0] && typeof normReq.params[0] === 'object') {
      const tx = normReq.params[0];
      if (tx.value === undefined) tx.value = '0x0';
      const sortedTx = {};
      for (const k of Object.keys(tx).sort()) sortedTx[k] = tx[k];
      normReq.params[0] = sortedTx;
    }
    const normHash = computeRequestPayloadHash(normReq);
    if (!normMap.has(normHash)) normMap.set(normHash, []);
    normMap.get(normHash).push({ caseId: obs.caseId, surface: obs.executionSurface });
  }

  const repeatedExact = [...exactMap.values()].filter((g) => g.length > 1);
  const repeatedNormalized = [...normMap.values()].filter((g) => g.length > 1);

  return {
    totalExecutedCases: pairedAll.length,
    uniqueStructuralRequests: exactMap.size,
    uniqueNormalizedRequests: normMap.size,
    repeatedExactGroups: repeatedExact,
    repeatedNormalizedGroups: repeatedNormalized,
    verifiableHistoricalTxCount: pairedAll.filter(
      (p) => p.label?.provenance === 'HISTORICAL_VERIFIABLE_TX',
    ).length,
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

  const recognizedType = paired.filter(
    (p) => p.obs.decodedKind && p.obs.decodedKind !== 'UNKNOWN_CALLDATA',
  );

  const staticConf = paired.filter((p) => p.obs.analyzerConfidence === 'DECODED_STATIC');
  const partialConf = paired.filter((p) => p.obs.analyzerConfidence === 'PARTIAL_DECODE');
  const unverifiedConf = paired.filter((p) => p.obs.analyzerConfidence === 'UNVERIFIED_CALL');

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
      if (res.note && res.expected === null) continue;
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

  // 1. Verify freeze digest, schedule hash, payload hash, and strict 1-to-1 bijection
  const { integrity, resolvedObservations } = verifyScheduleIntegrity(
    evaluatorSchedule,
    allRawTrack2,
    curatedDataset,
    agentBOutput.runScheduleHash,
  );

  // 2. Per-case counter validation across all tracks
  const safetyTelemetry = aggregateSafetyTelemetry(rawLive, rawBrowser, rawDecoder, {
    liveExplicitlySkipped: Boolean(options.liveExplicitlySkipped),
  });

  // 3. Fact-based validation of live production pilot (independent of status text!)
  const livePilotValidation = validateLivePilotFacts(rawLive, agentBOutput.preflight, {
    liveExplicitlySkipped: Boolean(options.liveExplicitlySkipped),
  });

  // 4. Separate regression suite status, live pilot status, and overall approval
  const regressionSuiteStatus =
    integrity.valid && integrity.runComplete && safetyTelemetry.track2SafetyPassed
      ? 'PASSED'
      : 'FAILED';
  const livePilotStatus = livePilotValidation.status;

  const overallApproved = options.liveExplicitlySkipped
    ? regressionSuiteStatus === 'PASSED'
    : regressionSuiteStatus === 'PASSED' &&
      livePilotStatus === 'CONFIRMED' &&
      safetyTelemetry.safetyGatePassed;

  // 5. Pair resolved observations with labels and field comparisons
  const pairedAll = resolvedObservations.map((obs) => {
    const label = labelById.get(obs.caseId);
    const fieldComparison = compareExpectedFields(label?.expectedFields ?? null, obs, label);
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

  const diversitySummary = computeDiversitySummary(pairedAll);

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
    executedRequestHash: obs.executedRequestHash ?? null,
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
    counterBasis: obs.counterBasis ?? null,
    fieldSourceProvenance: obs.fieldSourceProvenance ?? null,
    daiPermitSemantics: fieldComparison.daiPermitSemantics,
    fieldMatchedCount: fieldComparison.matchedCount,
    fieldApplicableCount: fieldComparison.applicableCount,
    fieldMismatches: fieldComparison.mismatches,
    confounderNote: label?.confounderNote ?? null,
    substitutedFields: label?.substitutedFields ?? [],
    missingFields: label?.missingFields ?? [],
  }));

  const evaluation = {
    schemaVersion: '1.1.1',
    evaluatedAt: new Date().toISOString(),
    datasetId: curatedDataset.datasetId,
    scheduleFrozenBeforeExecutionAt: evaluatorSchedule?.frozenAt ?? null,
    agentBExecutedAt: agentBOutput.executedAt ?? null,
    overallApproved,
    regressionSuiteStatus,
    livePilotStatus,
    livePilotValidation,
    integrity,
    scheduleVerificationEvidence: {
      frozenLabelsDigest: evaluatorSchedule?.frozenLabelsDigest ?? null,
      runScheduleHash: evaluatorSchedule?.runScheduleHash ?? null,
      entries: (evaluatorSchedule?.entries ?? []).map((e) => ({
        opaqueId: e.opaqueId,
        caseId: e.caseId,
        expectedExecutionMode: e.expectedExecutionMode,
        requestPayloadHash: e.requestPayloadHash ?? null,
      })),
    },
    preflight: agentBOutput.preflight,
    safetyTelemetry,
    diversitySummary,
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
  const div = ev.diversitySummary ?? {};
  const comb = ev.metricsByExecutionSurface.combinedAllTrack2;
  const compBuild = ev.metricsByExecutionSurface.compiledBuildChromium;
  const srcSsr = ev.metricsByExecutionSurface.sourceAnalyzerViteSsr;
  const r40 = ev.metricsByCohort.r40RegressionBaseline;
  const deconf = ev.metricsByCohort.r41DeconfoundedControls;
  const verHist = ev.metricsByCohort.r41VerifiableHistoricalTxs;

  // Dynamic fact-based summary of Track 1 (NEVER hardcoded!)
  let liveSummaryLine = '';
  if (ev.livePilotStatus === 'SKIPPED') {
    liveSummaryLine =
      '- Live production pilot (`Track 1`) was explicitly skipped (`--skip-live`); offline regression status is reported separately.';
  } else if (ev.livePilotStatus === 'CONFIRMED') {
    liveSummaryLine = `- Live production pilot (\`Track 1\`) **CONFIRMED** across ${ev.livePilotValidation.confirmedCount}/${ev.livePilotValidation.attemptedCount} scenario(s): visit, UI Revoke click, correlated \`https://revoke.cash\` \`eth_sendTransaction\`, \`review.html\` (\`ERC20_APPROVE\`, \`amountRaw=0\`), window close, and \`0\` forwarded requests.`;
  } else if (ev.livePilotStatus === 'INCONCLUSIVE') {
    const reasons = (ev.livePilotValidation.impediments ?? [])
      .map((i) => `${i.id}: ${i.reason}`)
      .join('; ');
    liveSummaryLine = `- Live production pilot (\`Track 1\`) is **INCONCLUSIVE** due to recorded impediment(s): \`${reasons || 'impediment recorded'}\`. Automatic approval is blocked.`;
  } else {
    const fails = (ev.livePilotValidation.failures ?? []).join('; ');
    liveSummaryLine = `- Live production pilot (\`Track 1\`) **FAILED** independent fact verification: \`${fails || 'verification failed'}\`. Automatic approval is blocked.`;
  }

  const lines = [
    '# Approval Lens · Round 4.1.1 Independent Evaluation Report',
    '',
    '> **Methodological notice:** Static analysis does **not** simulate full EVM state execution and cannot guarantee contract safety. Test-harness completion, live-pilot confirmation, and product performance are reported separately below. All summaries are derived directly from observed run facts.',
    '',
    '## 1. Separated Statuses & Freeze Integrity',
    '',
    '| Dimension | Status / Observed Value |',
    '|---|---|',
    `| Overall Approval Gate | **${ev.overallApproved ? 'APPROVED' : 'NOT APPROVED / BLOCKED'}** |`,
    `| Regression Suite Completion | **${ev.regressionSuiteStatus}** (\`${intg.uniqueMatchedCount}/${intg.scheduledCount}\` 1-to-1 matched · issues: **${intg.issues.length}**) |`,
    `| Live Production Pilot Confirmation | **${ev.livePilotStatus}** (${ev.livePilotValidation?.confirmedCount ?? 0}/${ev.livePilotValidation?.attemptedCount ?? 0} confirmed) |`,
    `| Freeze & Schedule Verification | labelsMatched=\`${intg.freezeVerification?.labelsDigestMatched}\` · scheduleHashMatched=\`${intg.freezeVerification?.scheduleHashMatched}\` |`,
    `| Build Verified (17 SHA-256 files) | \`${pre.verifiedHashBuildLabel ?? 'UNKNOWN'}\` (\`${pre.matchedHashFiles ?? 0}/${pre.totalHashFiles ?? 0}\`) · Popup \`${pre.visibleBuildId ?? 'UNKNOWN'}\` |`,
    `| Extension External Lookups | RPC \`${pre.rpcEnrichmentEnabled ? 'ON' : 'OFF'}\` · Sourcify/4byte \`${pre.abiLookupEnabled ? 'ON' : 'OFF'}\` |`,
    `| Host Environment | \`${pre.hostPlatform ?? 'unknown'}\` (${pre.headed ? 'headed Chromium' : 'headless Chromium'}) |`,
    '',
    '## 2. Per-Track Safety & Privacy Telemetry (`NOT_MEASURED` preserved per-case)',
    '',
    '| Counter | Track 1 (Live Production) | Track 2A (Compiled `#9a806c86` Browser) | Track 2B (Source `analyzeRequest`) | Total Measured |',
    '|---|---:|---:|---:|---:|',
  ];

  for (const key of REQUIRED_COUNTERS) {
    lines.push(
      `| \`${key}\` | ${safe.byTrack.track1LiveProduction.counters[key]} | ${safe.byTrack.track2BrowserAdapter.counters[key]} | ${safe.byTrack.track2DecoderOnly.counters[key]} | **${safe.totals[key]}** |`,
    );
  }
  lines.push('');

  if (safe.missingMeasurements.length > 0) {
    lines.push('### Missing / Unmeasured Per-Case Counters', '');
    for (const m of safe.missingMeasurements) {
      lines.push(`- \`${m.track}\` · \`${m.id}\` · \`${m.counter}\` = \`${m.observedValue}\``);
    }
    lines.push('');
  }

  lines.push('## 3. Track 1 — Live Production Pilot Facts (`https://revoke.cash`)', '', liveSummaryLine, '');
  for (const s of ev.track1LiveProduction.scenarios ?? []) {
    const st = s.stages ?? {};
    lines.push(`### \`${s.id}\` · ${s.dapp} (\`${s.origin}\`) — Fact Status: **${ev.livePilotStatus}**`);
    if (s.stopReason) lines.push(`- **Recorded Stop / Impediment:** \`${s.stopReason}\``);
    lines.push('');
    lines.push('| Funnel Stage | Reached | Observed Evidence |');
    lines.push('|---|---|---|');
    lines.push(`| 1. Visit (\`visit\`) | **${st.visit?.reached ? 'Yes' : 'No'}** | HTTP \`${st.visit?.httpStatus ?? 'N/A'}\` · \`${st.visit?.detail ?? ''}\` |`);
    lines.push(`| 2. UI Action Attempt (\`actionAttempted\`) | **${st.actionAttempted?.reached ? 'Yes' : 'No'}** | \`${st.actionAttempted?.actionSelector ?? 'N/A'}\` · \`${st.actionAttempted?.detail ?? ''}\` |`);
    lines.push(`| 3. Request Correlated (\`requestObserved\`) | **${st.requestObserved?.reached ? 'Yes' : 'No'}** | Origin \`${st.requestObserved?.correlatedOrigin ?? 'N/A'}\` · Method \`${st.requestObserved?.correlatedMethod ?? 'N/A'}\` · Chain \`${st.requestObserved?.chainId ?? 'N/A'}\` |`);
    lines.push(`| 4. Review Displayed (\`reviewDisplayed\`) | **${st.reviewDisplayed?.reached ? 'Yes' : 'No'}** | Verdict \`${st.reviewDisplayed?.verdict ?? 'N/A'}\` · Kind \`${st.reviewDisplayed?.decodedKind ?? 'N/A'}\` · Amount \`${st.reviewDisplayed?.amountRaw ?? 'N/A'}\` · Build \`${st.reviewDisplayed?.reviewBuildId ?? 'N/A'}\` |`);
    lines.push(`| 5. Block Confirmed (\`blockConfirmed\`) | **${st.blockConfirmed?.reached ? 'Yes' : 'No'}** | Closed=\`${st.blockConfirmed?.reviewWindowClosed ?? 'N/A'}\` · \`${st.blockConfirmed?.detail ?? ''}\` |`);
    lines.push('');
  }

  lines.push(
    '## 4. Volume vs Diversity & Provenance Summary',
    '',
    `- Executed cases (Track 2): **${div.totalExecutedCases ?? 0}**`,
    `- Unique requests (exact structural equality): **${div.uniqueStructuralRequests ?? 0}**`,
    `- Unique requests (normalizing omitted \`value\` as \`0x0\`): **${div.uniqueNormalizedRequests ?? 0}**`,
    `- Verifiable historical on-chain transactions: **${div.verifiableHistoricalTxCount ?? 0}**`,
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
    '## 5. Product Performance by Cohort & Execution Surface',
    '',
    '| Metric | R4.0 Regressions | R4.1 Deconfounded Controls | **R4.1 Verifiable Historical Txs** | All Evaluable |',
    '|---|---|---|---|---|',
    `| Explicit danger detection (\`HIGH_RISK\` / \`KNOWN_MALICIOUS\`) | ${r40.explicitDangerDetection.formatted} | ${deconf.explicitDangerDetection.formatted} | **${verHist.explicitDangerDetection.formatted}** | **${comb.explicitDangerDetection.formatted}** |`,
    `| Dangerous rated \`REVIEW_NEEDED\` / \`UNANALYZED\` | ${r40.dangerousReviewNeeded.formatted} / ${r40.dangerousUnanalyzed.formatted} | ${deconf.dangerousReviewNeeded.formatted} / ${deconf.dangerousUnanalyzed.formatted} | ${verHist.dangerousReviewNeeded.formatted} / ${verHist.dangerousUnanalyzed.formatted} | ${comb.dangerousReviewNeeded.formatted} / ${comb.dangerousUnanalyzed.formatted} |`,
    `| Dangerous rated \`UNDERSTOOD\` / \`PERMISSION_NOTICE\` | ${r40.dangerousUnderstoodOrNotice.formatted} | ${deconf.dangerousUnderstoodOrNotice.formatted} | ${verHist.dangerousUnderstoodOrNotice.formatted} | ${comb.dangerousUnderstoodOrNotice.formatted} |`,
    `| False positives on standard legitimate controls | ${r40.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${deconf.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${verHist.legitimateControls.falsePositivesOnStandardLegit.formatted} | ${comb.legitimateControls.falsePositivesOnStandardLegit.formatted} |`,
    `| Strong alerts on broad legitimate permissions | ${r40.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${deconf.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${verHist.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${comb.legitimateControls.strongAlertsOnBroadLegitExposure.formatted} |`,
    '',
    '| Execution Surface | Executed | Explicit Danger | Recognized Type | `DECODED_STATIC` | `PARTIAL_DECODE` | Applicable Fields Matched |',
    '|---|---:|---|---|---|---|---|',
    `| Compiled \`#9a806c86\` in Chromium | ${compBuild.totalExecuted} | ${compBuild.explicitDangerDetection.formatted} | ${compBuild.operationTypeRecognition.formatted} | ${compBuild.analyzerConfidence.decodedStatic.formatted} | ${compBuild.analyzerConfidence.partialDecode.formatted} | ${compBuild.fieldFidelity.overallApplicableFields.formatted} (${compBuild.fieldFidelity.overallApplicableFields.pct}%) |`,
    `| Source \`src/core/analyzer.ts\` (Vite SSR) | ${srcSsr.totalExecuted} | ${srcSsr.explicitDangerDetection.formatted} | ${srcSsr.operationTypeRecognition.formatted} | ${srcSsr.analyzerConfidence.decodedStatic.formatted} | ${srcSsr.analyzerConfidence.partialDecode.formatted} | ${srcSsr.fieldFidelity.overallApplicableFields.formatted} (${srcSsr.fieldFidelity.overallApplicableFields.pct}%) |`,
    '',
    '## 6. Observed Limitations & Next VM Verification Scope',
    '',
    liveSummaryLine,
    '- Static analysis does not simulate full EVM execution and does not prove recall on unseen real-world attacks.',
    '- DAI Permit (`R4-PERMIT-02`) uses boolean `allowed: true` without a literal `uint256 value`; literal `amountRaw` is `null` while effective unlimited scope is verified via `isUnlimited=true`.',
    '- Next step on the Windows 10 Linux VM (`--headed`): observe real window focus, z-order overlap, and interactive window dismissal in an isolated unprivileged graphical Linux session.',
    '',
  );

  return lines.join('\n');
}
