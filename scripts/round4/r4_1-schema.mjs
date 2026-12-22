import { createHash, randomInt } from 'node:crypto';
import {
  ALLOWED_PRODUCTION_ORIGINS,
  BLOCKED_SIGNING_METHODS,
  CASE_GROUPS,
  EVIDENCE_LEVELS,
  EXECUTION_MODES,
  EXPECTED_CLASSES,
  INCIDENT_PHASES,
  isAllowedBrowserDestination,
  READ_ONLY_PROVIDER_METHODS,
  ROUND4_REFERENCE_BRANCH,
  ROUND4_REFERENCE_BUILD_ID,
  ROUND4_REFERENCE_COMMIT,
  sanitizeStringForExport,
  sanitizeValueForExport,
  verifyExtensionBuildHashes,
} from './schema.mjs';

export {
  ALLOWED_PRODUCTION_ORIGINS,
  BLOCKED_SIGNING_METHODS,
  CASE_GROUPS,
  EVIDENCE_LEVELS,
  EXECUTION_MODES,
  EXPECTED_CLASSES,
  INCIDENT_PHASES,
  isAllowedBrowserDestination,
  READ_ONLY_PROVIDER_METHODS,
  ROUND4_REFERENCE_BRANCH,
  ROUND4_REFERENCE_BUILD_ID,
  ROUND4_REFERENCE_COMMIT,
  sanitizeStringForExport,
  sanitizeValueForExport,
  verifyExtensionBuildHashes,
};

export const PROVENANCE_LEVELS = Object.freeze([
  'SYNTHETIC',
  'RECONSTRUCTED',
  'HISTORICAL_VERIFIABLE_TX',
  'CAPTURED_ORIGINAL_REQUEST',
]);

export const SAMPLE_COHORTS = Object.freeze([
  'R4_0_REGRESSION',
  'R4_1_DECONFOUNDED_CONTROL',
  'R4_1_VERIFIABLE_HISTORICAL',
]);

export const WEB_ORIGIN_STATUSES = Object.freeze([
  'CAPTURED_ORIGIN',
  'PUBLIC_REPORT_MENTION_ONLY',
  'NONE',
]);

/**
 * Deterministic SHA-256 hash of the indispensable wallet request payload.
 */
export function computeRequestPayloadHash(walletRequest) {
  const canonical = {
    method: walletRequest?.method ?? null,
    chainIdHex: walletRequest?.chainIdHex ?? null,
    params: walletRequest?.params ?? [],
  };
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/**
 * Computes the frozen labels digest over the scheduled cases in canonical dataset order.
 * Recomputed by Agent C to detect any post-freeze label tampering.
 */
export function computeFrozenLabelsDigest(dataset, scheduledCaseIds = null) {
  const allowedSet = scheduledCaseIds ? new Set(scheduledCaseIds) : null;
  const relevant = (dataset?.cases ?? []).filter((c) =>
    allowedSet
      ? allowedSet.has(c.id)
      : c.evaluableInPrimary === true && c.executionMode !== 'EXCLUDED_NO_EXECUTION',
  );
  return createHash('sha256')
    .update(
      JSON.stringify(
        relevant.map((c) => ({
          id: c.id,
          expectedClass: c.expectedClass,
          provenance: c.provenance,
          expectedFields: c.expectedFields ?? null,
        })),
      ),
    )
    .digest('hex');
}

export function computeScheduleHash(entries) {
  return createHash('sha256').update(JSON.stringify(entries ?? [])).digest('hex');
}

/**
 * Validates a Round 4.1 curated dataset, enforcing honest provenance,
 * web-origin evidence rules, verifiable historical tx constraints, and exclusion invariants.
 */
export function validateCuratedDatasetR41(dataset) {
  const errors = [];
  if (!dataset || typeof dataset !== 'object') {
    return { valid: false, errors: ['Dataset must be a JSON object'] };
  }
  if (dataset.schemaVersion !== '1.1.0') {
    errors.push(`Unsupported schemaVersion: ${String(dataset.schemaVersion)} (expected 1.1.0)`);
  }
  if (!Array.isArray(dataset.cases) || dataset.cases.length === 0) {
    errors.push('Dataset must contain a non-empty cases array');
    return { valid: false, errors };
  }

  const seenIds = new Set();
  const seenHistoricalIncidentsInNewCohort = new Set();

  for (const item of dataset.cases) {
    if (!item.id || typeof item.id !== 'string') {
      errors.push('Case missing string id');
      continue;
    }
    if (seenIds.has(item.id)) {
      errors.push(`Duplicate case id: ${item.id}`);
    }
    seenIds.add(item.id);

    if (!SAMPLE_COHORTS.includes(item.sampleCohort)) {
      errors.push(`${item.id}: invalid sampleCohort ${item.sampleCohort}`);
    }
    if (!PROVENANCE_LEVELS.includes(item.provenance)) {
      errors.push(`${item.id}: invalid provenance ${item.provenance}`);
    }
    if (!CASE_GROUPS.includes(item.group)) {
      errors.push(`${item.id}: invalid group ${item.group}`);
    }
    if (!EVIDENCE_LEVELS.includes(item.evidenceLevel)) {
      errors.push(`${item.id}: invalid evidenceLevel ${item.evidenceLevel}`);
    }
    if (!INCIDENT_PHASES.includes(item.incidentPhase)) {
      errors.push(`${item.id}: invalid incidentPhase ${item.incidentPhase}`);
    }
    if (!EXPECTED_CLASSES.includes(item.expectedClass)) {
      errors.push(`${item.id}: invalid expectedClass ${item.expectedClass}`);
    }
    if (!EXECUTION_MODES.includes(item.executionMode)) {
      errors.push(`${item.id}: invalid executionMode ${item.executionMode}`);
    }

    if (
      !item.webOriginEvidence ||
      typeof item.webOriginEvidence.hasEvidence !== 'boolean' ||
      !WEB_ORIGIN_STATUSES.includes(item.webOriginEvidence.status)
    ) {
      errors.push(`${item.id}: invalid webOriginEvidence block`);
    }

    if (
      (item.provenance === 'SYNTHETIC' || item.provenance === 'RECONSTRUCTED') &&
      item.evidenceLevel === 'ORIGINAL_REQUEST'
    ) {
      errors.push(
        `${item.id}: provenance ${item.provenance} cannot claim evidenceLevel=ORIGINAL_REQUEST`,
      );
    }
    if (
      item.provenance === 'CAPTURED_ORIGINAL_REQUEST' &&
      item.webOriginEvidence?.hasEvidence !== true
    ) {
      errors.push(
        `${item.id}: CAPTURED_ORIGINAL_REQUEST requires webOriginEvidence.hasEvidence=true`,
      );
    }
    if (item.provenance === 'HISTORICAL_VERIFIABLE_TX') {
      if (!Number.isInteger(item.blockNumber) || item.blockNumber <= 0) {
        errors.push(`${item.id}: HISTORICAL_VERIFIABLE_TX requires positive integer blockNumber`);
      }
      if (typeof item.txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(item.txHash)) {
        errors.push(`${item.id}: HISTORICAL_VERIFIABLE_TX requires 64-hex txHash`);
      }
      if (!Array.isArray(item.substitutedFields) || item.substitutedFields.length === 0) {
        errors.push(`${item.id}: HISTORICAL_VERIFIABLE_TX must explicitly list substitutedFields`);
      }
    }
    if (item.sampleCohort === 'R4_1_VERIFIABLE_HISTORICAL') {
      if (item.provenance !== 'HISTORICAL_VERIFIABLE_TX') {
        errors.push(
          `${item.id}: R4_1_VERIFIABLE_HISTORICAL must not be padded with ${item.provenance}`,
        );
      }
      if (seenHistoricalIncidentsInNewCohort.has(item.incidentId)) {
        errors.push(
          `${item.id}: R4_1_VERIFIABLE_HISTORICAL requires distinct incidents; duplicate incidentId ${item.incidentId}`,
        );
      }
      seenHistoricalIncidentsInNewCohort.add(item.incidentId);
    }

    if (
      (item.evidenceLevel === 'INSUFFICIENT' || item.evidenceLevel === 'OBSERVABLE_CONSEQUENCE') &&
      item.evaluableInPrimary === true
    ) {
      errors.push(
        `${item.id}: evidenceLevel ${item.evidenceLevel} must have evaluableInPrimary=false`,
      );
    }
    if (item.evaluableInPrimary === false && (!item.exclusionReason || !item.exclusionReason.trim())) {
      errors.push(`${item.id}: excluded case must provide a non-empty exclusionReason`);
    }
    if (item.evaluableInPrimary === true && !item.walletRequest) {
      errors.push(`${item.id}: evaluable case must include walletRequest`);
    }
    if (item.executionMode === 'EXCLUDED_NO_EXECUTION' && item.evaluableInPrimary === true) {
      errors.push(`${item.id}: EXCLUDED_NO_EXECUTION cannot be evaluableInPrimary`);
    }
  }

  return { valid: errors.length === 0, errors };
}

function seededInt(seedState, maxExclusive) {
  let t = (seedState.value += 0x6d2b79f5);
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  const float = ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  return Math.floor(float * maxExclusive);
}

/**
 * Freezes ground-truth labels BEFORE execution, shuffles the scheduled cases,
 * binds each opaqueId to its requestPayloadHash, and emits strictly opaque blind inputs for Agent B.
 */
export function createFrozenBlindSchedule(dataset, options = {}) {
  const filterFn =
    options.filterFn ??
    ((c) => c.evaluableInPrimary === true && c.executionMode !== 'EXCLUDED_NO_EXECUTION');
  const eligible = dataset.cases.filter(filterFn);

  const frozenAt = new Date().toISOString();
  const frozenLabelsDigest = computeFrozenLabelsDigest(
    dataset,
    eligible.map((c) => c.id),
  );

  const shuffled = [...eligible];
  const seedState =
    typeof options.seed === 'number' ? { value: options.seed >>> 0 } : null;
  for (let i = shuffled.length - 1; i > 0; i -= 1) {
    const j = seedState ? seededInt(seedState, i + 1) : randomInt(0, i + 1);
    const tmp = shuffled[i];
    shuffled[i] = shuffled[j];
    shuffled[j] = tmp;
  }

  const scheduleEntries = shuffled.map((c, idx) => {
    const opaqueId = `BLIND-${String(idx + 1).padStart(3, '0')}`;
    const minimalReq = {
      method: c.walletRequest.method,
      chainIdHex: c.walletRequest.chainIdHex,
      params: c.walletRequest.params,
    };
    return {
      opaqueId,
      caseId: c.id,
      expectedTrack: c.track,
      expectedExecutionMode: c.executionMode,
      requestPayloadHash: computeRequestPayloadHash(minimalReq),
    };
  });

  const runScheduleHash = computeScheduleHash(scheduleEntries);

  const blindInputsForAgentB = {
    schemaVersion: '1.1.0',
    runScheduleHash,
    cases: shuffled.map((c, idx) => ({
      opaqueId: scheduleEntries[idx].opaqueId,
      executionMode: c.executionMode,
      walletRequest: {
        method: c.walletRequest.method,
        chainIdHex: c.walletRequest.chainIdHex,
        params: c.walletRequest.params,
      },
    })),
  };

  const evaluatorSchedule = {
    frozenAt,
    datasetId: dataset.datasetId,
    frozenLabelsDigest,
    runScheduleHash,
    scheduledCount: scheduleEntries.length,
    entries: scheduleEntries,
  };

  return {
    evaluatorSchedule,
    blindInputsForAgentB,
  };
}
