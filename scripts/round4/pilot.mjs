#!/usr/bin/env node
/**
 * Round 4.1 Hardened Pilot Runner (`npm run agents:round4:pilot`)
 *
 * - Freezes labels and builds a shuffled, strictly opaque schedule of 5 pilot cases
 *   (including real verifiable historical tx R41-HIST-01 + legitimate controls).
 * - Executes Track 1 interactive live production pilot on official https://revoke.cash
 *   (recording visit -> UI action attempt -> request correlation -> review display -> block confirmed).
 * - Enforces Agent C's 1-to-1 bijection check and end-to-end per-track safety telemetry gate.
 * - Writes separated Round 4.1 pilot outputs without modifying frozen Round 4.0 files.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveExtensionPaths } from './check.mjs';
import { runAgentACurationR41 } from './r4_1-agent-a-curate.mjs';
import { runAgentBInspectionR41 } from './r4_1-agent-b-browser.mjs';
import {
  evaluateRound41Results,
  renderRound41MarkdownReport,
} from './r4_1-agent-c-evaluate.mjs';
import { createFrozenBlindSchedule } from './r4_1-schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

async function main() {
  const args = process.argv.slice(2);
  const skipLive = args.includes('--skip-live');
  const headed = args.includes('--headed');
  const { extensionDir, sha256File } = resolveExtensionPaths(args, ROOT);

  const curated = await runAgentACurationR41({ rootDir: ROOT });

  // Select 5 pilot cases (including verifiable historical R41-HIST-01 + regression/legitimate controls)
  const pilotCaseIds = new Set([
    'R41-HIST-01',
    'R4-PERMIT-01',
    'R4-NFT-01',
    'R4-LEGIT-01',
    'R4-LEGIT-07',
  ]);
  const pilotSchedule = createFrozenBlindSchedule(curated.dataset, {
    filterFn: (c) => pilotCaseIds.has(c.id),
  });

  if (pilotSchedule.evaluatorSchedule.scheduledCount !== 5) {
    throw new Error(
      `Expected 5 scheduled pilot cases, got ${pilotSchedule.evaluatorSchedule.scheduledCount}`,
    );
  }

  console.log(
    `[Round 4.1 Pilot] Frozen 5 shuffled opaque cases + ${skipLive ? '0 (skipped)' : '1 interactive Revoke.cash'} live production check...`,
  );

  const agentB = await runAgentBInspectionR41({
    rootDir: ROOT,
    extensionDir,
    sha256File,
    headed,
    skipLive,
    blindInputs: pilotSchedule.blindInputsForAgentB,
  });

  const evaluation = evaluateRound41Results(
    curated.dataset,
    pilotSchedule.evaluatorSchedule,
    agentB,
    {
      liveExplicitlySkipped: skipLive,
      publicAllowlist: curated.publicAllowlist,
    },
  );
  const markdown = renderRound41MarkdownReport(evaluation);

  const outDir = path.join(ROOT, 'agents-results/round4');
  await mkdir(outDir, { recursive: true });
  await writeFile(
    path.join(outDir, 'pilot-evaluation-r4_1.json'),
    `${JSON.stringify(evaluation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(path.join(outDir, 'pilot-report-r4_1.md'), markdown, 'utf8');

  const m = evaluation.metricsByExecutionSurface.combinedAllTrack2;
  const live0 = evaluation.track1LiveProduction.scenarios[0];

  console.log(
    `[Round 4.1 Pilot] Build: ${evaluation.preflight.verifiedHashBuildLabel} | 1-to-1 Bijection: ${evaluation.integrity.uniqueMatchedCount}/${evaluation.integrity.scheduledCount} (issues=${evaluation.integrity.issues.length})`,
  );
  if (live0) {
    const st = live0.stages;
    console.log(
      `[Round 4.1 Pilot] Live Revoke.cash funnel: status=${live0.status} | visit=${st.visit.reached} | action=${st.actionAttempted.reached} | observed=${st.requestObserved.reached} | review=${st.reviewDisplayed.reached} | blocked=${st.blockConfirmed.reached}`,
    );
  }
  console.log(
    `[Round 4.1 Pilot] Explicit danger: ${m.explicitDangerDetection.formatted} | Field fidelity: ${m.fieldFidelity.overallApplicableFields.formatted}`,
  );
  console.log(
    `[Round 4.1 Pilot] Totals (all tracks): sigs=${evaluation.safetyTelemetry.totals.realSignatures}, broadcasts=${evaluation.safetyTelemetry.totals.realBroadcasts}, forwarded=${evaluation.safetyTelemetry.totals.forwardedToWalletCount}, extQueries=${evaluation.safetyTelemetry.totals.extensionExternalQueryCount}, providerRpc=${evaluation.safetyTelemetry.totals.providerRpcCount}`,
  );

  if (!evaluation.overallApproved) {
    console.error('[Round 4.1 Pilot] FAILED approval gate:', {
      integrityIssues: evaluation.integrity.issues,
      safetyGatePassed: evaluation.safetyTelemetry.safetyGatePassed,
      unmeasuredInTotals: evaluation.safetyTelemetry.unmeasuredInTotals,
    });
    process.exitCode = 1;
  } else {
    console.log('[Round 4.1 Pilot] PASSED all integrity, telemetry, and live-funnel gates.');
  }
}

main().catch((err) => {
  console.error('[Round 4.1 Pilot] Error:', err);
  process.exit(1);
});
