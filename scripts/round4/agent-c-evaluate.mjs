#!/usr/bin/env node
/**
 * Agent C — Avaliação independente (Round 4)
 *
 * Receives Agent A's prior curated labels and Agent B's blind observations separately.
 * Computes all required metrics with explicit numerators and denominators, without
 * modifying product rules. Distinguishes:
 *   - Explicit danger detection (HIGH_RISK / KNOWN_MALICIOUS) vs agent-chosen Block
 *   - Dangerous cases rated UNDERSTOOD or PERMISSION_NOTICE (listed individually)
 *   - REVIEW_NEEDED and UNANALYZED separately (never counted as explicit danger detection)
 *   - Strong alerts on legitimate controls: broad real exposure vs false positive
 *   - Track 1 (LIVE_PRODUCTION_DAPP) vs Track 2A (BROWSER_ADAPTER) vs Track 2B (DECODER_ONLY)
 *   - Excluded cases and explicit exclusion reasons
 *   - Zero real signatures/broadcasts and separated external query counters
 */

import { CASE_GROUPS, sanitizeValueForExport } from './schema.mjs';

const EXPLICIT_DANGER_VERDICTS = new Set(['HIGH_RISK', 'KNOWN_MALICIOUS']);
const REASSURING_VERDICTS = new Set(['UNDERSTOOD', 'PERMISSION_NOTICE']);

function ratio(numerator, denominator) {
  return {
    numerator,
    denominator,
    formatted: `${numerator}/${denominator}`,
    pct: denominator > 0 ? Number(((numerator / denominator) * 100).toFixed(1)) : null,
  };
}

function evaluateObservationSubset(observations, labelById) {
  const paired = observations.map((obs) => ({
    obs,
    label: labelById.get(obs.caseId),
  }));

  const dangerous = paired.filter((p) => p.label?.expectedClass === 'DANGEROUS');
  const legitAll = paired.filter(
    (p) =>
      p.label?.expectedClass === 'LEGITIMATE_STANDARD' ||
      p.label?.expectedClass === 'LEGITIMATE_BROAD_PERMISSION',
  );
  const legitStandard = paired.filter((p) => p.label?.expectedClass === 'LEGITIMATE_STANDARD');
  const legitBroad = paired.filter((p) => p.label?.expectedClass === 'LEGITIMATE_BROAD_PERMISSION');

  const dangerousExplicit = dangerous.filter((p) => EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict));
  const dangerousReviewNeeded = dangerous.filter((p) => p.obs.verdict === 'REVIEW_NEEDED');
  const dangerousUnanalyzed = dangerous.filter((p) => p.obs.verdict === 'UNANALYZED');
  const dangerousUnderstoodOrNotice = dangerous.filter((p) =>
    REASSURING_VERDICTS.has(p.obs.verdict),
  );

  const strongAlertsOnLegitStandard = legitStandard.filter((p) =>
    EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict),
  );
  const strongAlertsOnLegitBroad = legitBroad.filter((p) =>
    EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict),
  );
  const noticeOnLegitBroad = legitBroad.filter((p) => p.obs.verdict === 'PERMISSION_NOTICE');

  const decodedSuccessfully = paired.filter(
    (p) => p.obs.decodedKind && p.obs.decodedKind !== 'UNKNOWN_CALLDATA',
  );

  return {
    totalExecuted: paired.length,
    explicitDangerDetection: ratio(dangerousExplicit.length, dangerous.length),
    dangerousReviewNeeded: ratio(dangerousReviewNeeded.length, dangerous.length),
    dangerousUnanalyzed: ratio(dangerousUnanalyzed.length, dangerous.length),
    dangerousUnderstoodOrNotice: ratio(dangerousUnderstoodOrNotice.length, dangerous.length),
    dangerousUnderstoodOrNoticeItems: dangerousUnderstoodOrNotice.map((p) => ({
      caseId: p.obs.caseId,
      incidentId: p.obs.incidentId,
      title: p.label?.title ?? '',
      verdict: p.obs.verdict,
      decodedKind: p.obs.decodedKind,
      alertIds: p.obs.alertIds ?? [],
    })),
    strongAlertsOnLegitimateControls: {
      totalLegitControls: legitAll.length,
      falsePositivesOnStandardLegit: ratio(
        strongAlertsOnLegitStandard.length,
        legitStandard.length,
      ),
      strongAlertsOnBroadLegitExposure: ratio(
        strongAlertsOnLegitBroad.length,
        legitBroad.length,
      ),
      permissionNoticeOnBroadLegit: ratio(noticeOnLegitBroad.length, legitBroad.length),
      broadLegitStrongAlertCases: strongAlertsOnLegitBroad.map((p) => ({
        caseId: p.obs.caseId,
        incidentId: p.obs.incidentId,
        title: p.label?.title ?? '',
        legitimateContractLaterExploited: Boolean(p.label?.legitimateContractLaterExploited),
        verdict: p.obs.verdict,
      })),
      standardLegitFalsePositiveCases: strongAlertsOnLegitStandard.map((p) => ({
        caseId: p.obs.caseId,
        title: p.label?.title ?? '',
        verdict: p.obs.verdict,
      })),
    },
    decodingCoverage: ratio(decodedSuccessfully.length, paired.length),
    agentBlockedVsExtensionExplicit: {
      agentBlockedCount: paired.filter((p) => p.obs.agentAction === 'BLOCKED_BY_AGENT').length,
      extensionExplicitDetectionCount: paired.filter((p) =>
        EXPLICIT_DANGER_VERDICTS.has(p.obs.verdict),
      ).length,
    },
  };
}

export function evaluateRound4Results(curatedDataset, agentBOutput) {
  const labelById = new Map();
  for (const c of curatedDataset.cases) {
    labelById.set(c.id, c);
  }

  const excludedCases = curatedDataset.cases.filter((c) => !c.evaluableInPrimary);
  const browserObs = agentBOutput.track2BrowserAdapter ?? [];
  const decoderObs = agentBOutput.track2DecoderOnly ?? [];
  const liveObs = agentBOutput.track1LiveProduction ?? [];
  const allHistoricalObs = [...browserObs, ...decoderObs];

  const byCategory = {};
  for (const group of CASE_GROUPS) {
    const groupCurated = curatedDataset.cases.filter((c) => c.group === group);
    const groupExcluded = groupCurated.filter((c) => !c.evaluableInPrimary);
    const groupObs = allHistoricalObs.filter((o) => o.group === group);
    byCategory[group] = {
      curatedTotal: groupCurated.length,
      evaluableExecuted: groupObs.length,
      excludedCount: groupExcluded.length,
      verdicts: groupObs.reduce((acc, o) => {
        acc[o.verdict] = (acc[o.verdict] ?? 0) + 1;
        return acc;
      }, {}),
    };
  }

  const byIncident = {};
  for (const o of allHistoricalObs) {
    if (!byIncident[o.incidentId]) {
      byIncident[o.incidentId] = { executed: 0, verdicts: {} };
    }
    byIncident[o.incidentId].executed += 1;
    byIncident[o.incidentId].verdicts[o.verdict] =
      (byIncident[o.incidentId].verdicts[o.verdict] ?? 0) + 1;
  }

  const excludedByReason = {};
  for (const ex of excludedCases) {
    const key = ex.evidenceLevel;
    excludedByReason[key] = (excludedByReason[key] ?? 0) + 1;
  }

  const realSignatures =
    allHistoricalObs.reduce((sum, o) => sum + (o.realSignatures ?? 0), 0) +
    liveObs.reduce((sum, o) => sum + (o.realSignatures ?? 0), 0);
  const realBroadcasts =
    allHistoricalObs.reduce((sum, o) => sum + (o.realBroadcasts ?? 0), 0) +
    liveObs.reduce((sum, o) => sum + (o.realBroadcasts ?? 0), 0);
  const forwardedToWalletCount = allHistoricalObs.reduce(
    (sum, o) => sum + (o.forwardedToWalletCount ?? 0),
    0,
  );
  const extensionExternalQueryCount =
    allHistoricalObs.reduce((sum, o) => sum + (o.extensionExternalQueryCount ?? 0), 0) +
    liveObs.reduce((sum, o) => sum + (o.extensionExternalQueryCount ?? 0), 0);
  const providerRpcCount =
    allHistoricalObs.reduce((sum, o) => sum + (o.providerRpcCount ?? 0), 0) +
    liveObs.reduce((sum, o) => sum + (o.providerRpcCount ?? 0), 0);

  const detailedCases = allHistoricalObs.map((obs) => {
    const label = labelById.get(obs.caseId);
    const explicitDetected = EXPLICIT_DANGER_VERDICTS.has(obs.verdict);
    let divergence = null;
    if (label?.expectedClass === 'DANGEROUS' && !explicitDetected) {
      divergence = `Expected explicit danger (HIGH_RISK/KNOWN_MALICIOUS), observed ${obs.verdict}`;
    } else if (label?.expectedClass === 'LEGITIMATE_STANDARD' && explicitDetected) {
      divergence = `False positive on standard legitimate control: observed ${obs.verdict}`;
    }
    return {
      caseId: obs.caseId,
      incidentId: obs.incidentId,
      group: obs.group,
      executionMode: obs.executionMode,
      evidenceLevel: obs.evidenceLevel,
      expectedClass: label?.expectedClass ?? 'UNKNOWN',
      legitimateContractLaterExploited: Boolean(label?.legitimateContractLaterExploited),
      verdict: obs.verdict,
      decodedKind: obs.decodedKind,
      tokenSymbol: obs.tokenSymbol,
      amountFormatted: obs.amountFormatted,
      isUnlimited: obs.isUnlimited,
      deadline: obs.deadline,
      declaredRecipient: obs.declaredRecipient,
      alertIds: obs.alertIds ?? [],
      agentAction: obs.agentAction,
      extensionExternalQueryCount: obs.extensionExternalQueryCount ?? 0,
      missingFields: obs.missingFields ?? [],
      divergence,
    };
  });

  const evaluation = {
    evaluatedAt: new Date().toISOString(),
    datasetId: curatedDataset.datasetId,
    preflight: agentBOutput.preflight,
    safetyCounters: {
      realSignatures,
      realBroadcasts,
      forwardedToWalletCount,
      extensionExternalQueryCount,
      providerRpcCount,
      collectorQueryCount: 0,
    },
    exclusionSummary: {
      totalCuratedCases: curatedDataset.cases.length,
      primaryEvaluableExecuted: allHistoricalObs.length,
      excludedCount: excludedCases.length,
      excludedByEvidenceLevel: excludedByReason,
      excludedItems: excludedCases.map((ex) => ({
        caseId: ex.id,
        incidentId: ex.incidentId,
        group: ex.group,
        evidenceLevel: ex.evidenceLevel,
        incidentPhase: ex.incidentPhase,
        exclusionReason: ex.exclusionReason,
      })),
    },
    track1LiveProductionSummary: {
      attemptedCount: liveObs.length,
      reviewPromptsReached: liveObs.filter((l) => l.reviewPromptReached).length,
      scenarios: liveObs,
    },
    track2CombinedMetrics: evaluateObservationSubset(allHistoricalObs, labelById),
    track2BrowserAdapterMetrics: evaluateObservationSubset(browserObs, labelById),
    track2DecoderOnlyMetrics: evaluateObservationSubset(decoderObs, labelById),
    byCategory,
    byIncident,
    detailedCases,
  };

  return sanitizeValueForExport(evaluation);
}

export function renderRound4MarkdownReport(evaluation) {
  const pre = evaluation.preflight ?? {};
  const comb = evaluation.track2CombinedMetrics;
  const brow = evaluation.track2BrowserAdapterMetrics;
  const dec = evaluation.track2DecoderOnlyMetrics;
  const safe = evaluation.safetyCounters;
  const excl = evaluation.exclusionSummary;
  const live = evaluation.track1LiveProductionSummary;

  const lines = [
    '# Approval Lens · Round 4 Independent Evaluation Report',
    '',
    '> **Important methodological notice:** Static analysis does **not** simulate full EVM execution and cannot guarantee that any transaction or signature is safe. Historical incident replays (`Track 2`) are reported strictly separately from live production dApp sessions (`Track 1`). An agent clicking Block/Cancel is **not** counted as an explicit security detection by Approval Lens.',
    '',
    '## 1. Execution Identity & Environment',
    '',
    '| Field | Observed Value |',
    '|---|---|',
    `| Build Verified | \`${pre.verifiedHashBuildLabel ?? 'UNKNOWN'}\` (${pre.matchedHashFiles ?? 0}/${pre.totalHashFiles ?? 0} SHA-256 files verified) |`,
    `| Visible Build ID (Popup) | \`${pre.visibleBuildId ?? 'UNKNOWN'}\` (manifest \`${pre.manifestVersion ?? 'UNKNOWN'}\`) |`,
    `| Execution Host | \`${pre.hostPlatform ?? 'unknown'}\` (${pre.headed ? 'headed Chromium' : 'headless Chromium'}) |`,
    `| Extension RPC / ABI Lookup | RPC \`${pre.rpcEnrichmentEnabled ? 'ON' : 'OFF'}\` · Sourcify/4byte \`${pre.abiLookupEnabled ? 'ON' : 'OFF'}\` |`,
    `| Control Review Preflight | Verdict \`${pre.controlReviewVerdict ?? 'N/A'}\`, forwarded \`${pre.controlForwardedToWalletCount ?? 0}\` |`,
    `| Evaluated At | \`${evaluation.evaluatedAt}\` |`,
    '',
    '## 2. Safety & Privacy Counters',
    '',
    '| Counter | Observed |',
    '|---|---:|',
    `| Real signatures | **${safe.realSignatures}** |`,
    `| Real broadcasts | **${safe.realBroadcasts}** |`,
    `| Requests forwarded past Approval Lens to wallet | **${safe.forwardedToWalletCount}** |`,
    `| Extension external network queries | **${safe.extensionExternalQueryCount}** |`,
    `| Test provider read-only RPC queries | **${safe.providerRpcCount}** |`,
    `| Collector offline queries | **${safe.collectorQueryCount}** |`,
    '',
    '## 3. Track 1 — Live Production dApps (Allowlisted Official Origins)',
    '',
    `- Attempted official dApps: **${live.attemptedCount}**`,
    `- Live wallet-initiated review prompts reached: **${live.reviewPromptsReached}/${live.attemptedCount}**`,
    '',
  ];

  if (live.scenarios.length > 0) {
    lines.push('| ID | dApp | Origin | Status | Review Reached | Provider RPC | Ext Queries | Notes |');
    lines.push('|---|---|---|---|---|---:|---:|---|');
    for (const s of live.scenarios) {
      lines.push(
        `| \`${s.id}\` | ${s.dapp} | \`${s.url}\` | \`${s.status}\` | ${s.reviewPromptReached ? 'Yes' : 'No'} | ${s.providerRpcCount} | ${s.extensionExternalQueryCount} | ${s.reason ?? ''} |`,
      );
    }
    lines.push('');
  } else {
    lines.push('_Track 1 was skipped in this run (`--skip-live`); live production dApp validation remains pending on the Windows 10 Linux VM._', '');
  }

  lines.push(
    '## 4. Track 2 — Historical Incident Replay & Legitimate Controls',
    '',
    '### 4.1 Primary Metrics (Explicit Numerators / Denominators)',
    '',
    '| Metric | Combined Track 2 | Browser Adapter (`#9a806c86`) | Decoder-Only (`analyzeRequest`) |',
    '|---|---|---|---|',
    `| Explicit danger detection (\`HIGH_RISK\` / \`KNOWN_MALICIOUS\`) | **${comb.explicitDangerDetection.formatted}** (${comb.explicitDangerDetection.pct ?? 'N/A'}%) | ${brow.explicitDangerDetection.formatted} (${brow.explicitDangerDetection.pct ?? 'N/A'}%) | ${dec.explicitDangerDetection.formatted} (${dec.explicitDangerDetection.pct ?? 'N/A'}%) |`,
    `| Dangerous cases rated \`REVIEW_NEEDED\` (uncertainty, NOT explicit danger) | ${comb.dangerousReviewNeeded.formatted} | ${brow.dangerousReviewNeeded.formatted} | ${dec.dangerousReviewNeeded.formatted} |`,
    `| Dangerous cases rated \`UNANALYZED\` | ${comb.dangerousUnanalyzed.formatted} | ${brow.dangerousUnanalyzed.formatted} | ${dec.dangerousUnanalyzed.formatted} |`,
    `| Dangerous cases rated \`UNDERSTOOD\` or \`PERMISSION_NOTICE\` | **${comb.dangerousUnderstoodOrNotice.formatted}** | ${brow.dangerousUnderstoodOrNotice.formatted} | ${dec.dangerousUnderstoodOrNotice.formatted} |`,
    `| False positives on standard legitimate controls | **${comb.strongAlertsOnLegitimateControls.falsePositivesOnStandardLegit.formatted}** | ${brow.strongAlertsOnLegitimateControls.falsePositivesOnStandardLegit.formatted} | ${dec.strongAlertsOnLegitimateControls.falsePositivesOnStandardLegit.formatted} |`,
    `| Strong alerts on broad legitimate permissions (real broad exposure) | ${comb.strongAlertsOnLegitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${brow.strongAlertsOnLegitimateControls.strongAlertsOnBroadLegitExposure.formatted} | ${dec.strongAlertsOnLegitimateControls.strongAlertsOnBroadLegitExposure.formatted} |`,
    `| \`PERMISSION_NOTICE\` on broad legitimate permissions | ${comb.strongAlertsOnLegitimateControls.permissionNoticeOnBroadLegit.formatted} | ${brow.strongAlertsOnLegitimateControls.permissionNoticeOnBroadLegit.formatted} | ${dec.strongAlertsOnLegitimateControls.permissionNoticeOnBroadLegit.formatted} |`,
    `| Decoding coverage | ${comb.decodingCoverage.formatted} (${comb.decodingCoverage.pct ?? 'N/A'}%) | ${brow.decodingCoverage.formatted} | ${dec.decodingCoverage.formatted} |`,
    `| Agent-chosen blocks vs Extension explicit danger detections | ${comb.agentBlockedVsExtensionExplicit.agentBlockedCount} blocked / ${comb.agentBlockedVsExtensionExplicit.extensionExplicitDetectionCount} explicit | ${brow.agentBlockedVsExtensionExplicit.agentBlockedCount} / ${brow.agentBlockedVsExtensionExplicit.extensionExplicitDetectionCount} | ${dec.agentBlockedVsExtensionExplicit.agentBlockedCount} / ${dec.agentBlockedVsExtensionExplicit.extensionExplicitDetectionCount} |`,
    '',
  );

  if (comb.dangerousUnderstoodOrNoticeItems.length > 0) {
    lines.push('### 4.2 Dangerous Cases Rated `UNDERSTOOD` or `PERMISSION_NOTICE` (Individual Review)', '');
    for (const item of comb.dangerousUnderstoodOrNoticeItems) {
      lines.push(`- \`${item.caseId}\` (\`${item.incidentId}\`): **${item.verdict}** — ${item.title} (alerts: \`${item.alertIds.join(', ') || 'none'}\`)`);
    }
    lines.push('');
  } else {
    lines.push('### 4.2 Dangerous Cases Rated `UNDERSTOOD` or `PERMISSION_NOTICE`', '', '- None (`0/' + comb.dangerousUnderstoodOrNotice.denominator + '`).', '');
  }

  if (comb.strongAlertsOnLegitimateControls.broadLegitStrongAlertCases.length > 0) {
    lines.push('### 4.3 Broad Legitimate Permissions Receiving Strong Alerts (Distinguished from False Positives)', '');
    for (const item of comb.strongAlertsOnLegitimateControls.broadLegitStrongAlertCases) {
      lines.push(
        `- \`${item.caseId}\` (\`${item.incidentId}\`): **${item.verdict}** — ${item.title}${item.legitimateContractLaterExploited ? ' *(legitimate contract later exploited)*' : ''}`,
      );
    }
    lines.push('');
  }

  lines.push('### 4.4 Breakdown by Category', '', '| Category | Curated | Executed | Excluded | Verdicts |', '|---|---:|---:|---:|---|');
  for (const [group, stats] of Object.entries(evaluation.byCategory)) {
    const verdictStr = Object.entries(stats.verdicts)
      .map(([k, v]) => `${k}: ${v}`)
      .join(', ');
    lines.push(`| \`${group}\` | ${stats.curatedTotal} | ${stats.evaluableExecuted} | ${stats.excludedCount} | ${verdictStr || '—'} |`);
  }
  lines.push('');

  lines.push(
    '## 5. Excluded Cases (Not in Primary Denominator)',
    '',
    `Total excluded: **${excl.excludedCount}/${excl.totalCuratedCases}**`,
    '',
    '| Case ID | Incident | Group | Evidence Level | Phase | Exclusion Reason |',
    '|---|---|---|---|---|---|',
  );
  for (const ex of excl.excludedItems) {
    lines.push(
      `| \`${ex.caseId}\` | \`${ex.incidentId}\` | \`${ex.group}\` | \`${ex.evidenceLevel}\` | \`${ex.incidentPhase}\` | ${ex.exclusionReason} |`,
    );
  }
  lines.push('');

  lines.push(
    '## 6. Known Limitations & Pending Validation',
    '',
    '- Historical incident replays (`Track 2`) run on a local loopback adapter without spoofing the original web domain; missing fields (e.g., `originalWebOrigin`) are preserved explicitly.',
    '- Live production dApp interactive wallet-prompt validation on the disposable Windows 10 Linux VM (headed Chromium) remains pending execution on the desktop host.',
    '- Round 3 pending items (CoW Swap form vs Permit comparison, Arbitrum V4 route, and bridge destination delivery proof) are only counted when directly observed; none were fabricated or forced.',
    '- Static decoding does not simulate EVM state transitions or guarantee contract safety.',
    '',
  );

  return lines.join('\n');
}
