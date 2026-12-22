#!/usr/bin/env node
/**
 * Round 4.1.1 Hardened Pilot Runner (`npm run agents:round4:pilot`)
 *
 * Writes outputs to a per-run directory under agents-results/round4/runs/<runId>/
 * (or custom --out-dir <path>) without overwriting any frozen baseline files.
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

function makeRunId(prefix) {
  return `${prefix}-${new Date().toISOString().replace(/[:.]/g, '-')}`;
}

async function main() {
  const args = process.argv.slice(2);
  const skipLive = args.includes('--skip-live');
  const headed = args.includes('--headed');
  const outIdx = args.indexOf('--out-dir');
  const runId = makeRunId('pilot');
  const outDir =
    outIdx !== -1 && args[outIdx + 1]
      ? path.resolve(args[outIdx + 1])
      : path.join(ROOT, 'agents-results/round4/runs', runId);

  const { extensionDir, sha256File } = resolveExtensionPaths(args, ROOT);
  const curated = await runAgentACurationR41({ rootDir: ROOT, dryRun: true });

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
    `[Round 4.1.1 Pilot] Run ${runId}: 5 shuffled opaque cases + ${skipLive ? '0 (skipped)' : '1 interactive Revoke.cash'} live production check...`,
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

  await mkdir(outDir, { recursive: true });
  await writeFile(
    path.join(outDir, 'pilot-evaluation.json'),
    `${JSON.stringify(evaluation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(path.join(outDir, 'pilot-report.md'), markdown, 'utf8');

  const m = evaluation.metricsByExecutionSurface.combinedAllTrack2;
  console.log(
    `[Round 4.1.1 Pilot] Build: ${evaluation.preflight.verifiedHashBuildLabel} | Regression: ${evaluation.regressionSuiteStatus} | Live Pilot: ${evaluation.livePilotStatus}`,
  );
  console.log(
    `[Round 4.1.1 Pilot] Explicit danger: ${m.explicitDangerDetection.formatted} | Field fidelity: ${m.fieldFidelity.overallApplicableFields.formatted}`,
  );
  console.log(
    `[Round 4.1.1 Pilot] Totals: sigs=${evaluation.safetyTelemetry.totals.realSignatures}, broadcasts=${evaluation.safetyTelemetry.totals.realBroadcasts}, forwarded=${evaluation.safetyTelemetry.totals.forwardedToWalletCount}, extQueries=${evaluation.safetyTelemetry.totals.extensionExternalQueryCount}, providerRpc=${evaluation.safetyTelemetry.totals.providerRpcCount}`,
  );
  console.log(`[Round 4.1.1 Pilot] Saved per-run outputs to ${path.relative(ROOT, outDir)}`);

  if (!evaluation.overallApproved) {
    console.error('[Round 4.1.1 Pilot] FAILED approval gate:', {
      regressionSuiteStatus: evaluation.regressionSuiteStatus,
      livePilotStatus: evaluation.livePilotStatus,
      integrityIssues: evaluation.integrity.issues,
      liveFailures: evaluation.livePilotValidation.failures,
      liveImpediments: evaluation.livePilotValidation.impediments,
      missingMeasurements: evaluation.safetyTelemetry.missingMeasurements,
    });
    process.exitCode = 1;
  } else {
    console.log('[Round 4.1.1 Pilot] PASSED all integrity, telemetry, and live-pilot fact gates.');
  }
}

main().catch((err) => {
  console.error('[Round 4.1.1 Pilot] Error:', err);
  process.exit(1);
});
