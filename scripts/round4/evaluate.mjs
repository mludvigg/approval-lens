#!/usr/bin/env node
/**
 * Round 4.1.1 Full Evaluation Runner (`npm run agents:round4:evaluate`)
 *
 * Preserves frozen Round 4.0 and Round 4.1.0 outputs untouched, writing each new run
 * into a dedicated per-run directory (`agents-results/round4/runs/<runId>/` or `--out-dir`).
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
  const runId = makeRunId('eval');
  const outDir =
    outIdx !== -1 && args[outIdx + 1]
      ? path.resolve(args[outIdx + 1])
      : path.join(ROOT, 'agents-results/round4/runs', runId);

  const { extensionDir, sha256File } = resolveExtensionPaths(args, ROOT);
  const curated = await runAgentACurationR41({ rootDir: ROOT, dryRun: true });
  console.log(
    `[Round 4.1.1 Evaluate] Run ${runId}: frozen schedule for ${curated.evaluableCount} shuffled opaque cases (${curated.excludedCount} excluded).`,
  );

  const agentB = await runAgentBInspectionR41({
    rootDir: ROOT,
    extensionDir,
    sha256File,
    headed,
    skipLive,
    blindInputs: curated.blindInputsForAgentB,
  });

  const evaluation = evaluateRound41Results(
    curated.dataset,
    curated.evaluatorSchedule,
    agentB,
    {
      liveExplicitlySkipped: skipLive,
      publicAllowlist: curated.publicAllowlist,
    },
  );
  const markdown = renderRound41MarkdownReport(evaluation);

  await mkdir(outDir, { recursive: true });
  await writeFile(
    path.join(outDir, 'evaluation.json'),
    `${JSON.stringify(evaluation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(path.join(outDir, 'evaluation-report.md'), markdown, 'utf8');

  const comb = evaluation.metricsByExecutionSurface.combinedAllTrack2;
  console.log(
    `[Round 4.1.1 Evaluate] Build: ${evaluation.preflight.verifiedHashBuildLabel} | Regression: ${evaluation.regressionSuiteStatus} | Live Pilot: ${evaluation.livePilotStatus}`,
  );
  console.log(
    `[Round 4.1.1 Evaluate] Explicit danger: ${comb.explicitDangerDetection.formatted} | Diversity: ${evaluation.diversitySummary.uniqueStructuralRequests} structural / ${evaluation.diversitySummary.uniqueNormalizedRequests} normalized`,
  );
  console.log(
    `[Round 4.1.1 Evaluate] Field fidelity: ${comb.fieldFidelity.overallApplicableFields.formatted} (${comb.fieldFidelity.overallApplicableFields.pct}%)`,
  );
  console.log(
    `[Round 4.1.1 Evaluate] Totals: sigs=${evaluation.safetyTelemetry.totals.realSignatures}, broadcasts=${evaluation.safetyTelemetry.totals.realBroadcasts}, forwarded=${evaluation.safetyTelemetry.totals.forwardedToWalletCount}, extQueries=${evaluation.safetyTelemetry.totals.extensionExternalQueryCount}, providerRpc=${evaluation.safetyTelemetry.totals.providerRpcCount}`,
  );
  console.log(`[Round 4.1.1 Evaluate] Saved per-run outputs to ${path.relative(ROOT, outDir)}`);

  if (!evaluation.overallApproved) {
    console.error('[Round 4.1.1 Evaluate] Run failed approval gate!', {
      integrityIssues: evaluation.integrity.issues,
      liveFailures: evaluation.livePilotValidation.failures,
      liveImpediments: evaluation.livePilotValidation.impediments,
      missingMeasurements: evaluation.safetyTelemetry.missingMeasurements,
    });
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('[Round 4.1.1 Evaluate] Error:', err);
  process.exit(1);
});
