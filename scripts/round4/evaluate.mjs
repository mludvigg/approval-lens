#!/usr/bin/env node
/**
 * Round 4.1 Full Evaluation Runner (`npm run agents:round4:evaluate`)
 *
 * Preserves frozen Round 4.0 outputs untouched, and writes separated Round 4.1 outputs:
 *   - evaluation/round4/latest-evaluation-r4_1.json
 *   - docs/round4/ROUND_4_1_EVALUATION_REPORT.md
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

async function main() {
  const args = process.argv.slice(2);
  const skipLive = args.includes('--skip-live');
  const headed = args.includes('--headed');
  const { extensionDir, sha256File } = resolveExtensionPaths(args, ROOT);

  const curated = await runAgentACurationR41({ rootDir: ROOT });
  console.log(
    `[Round 4.1 Evaluate] Frozen schedule for ${curated.evaluableCount} shuffled opaque cases (${curated.excludedCount} excluded).`,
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

  const evalDir = path.join(ROOT, 'evaluation/round4');
  const docsDir = path.join(ROOT, 'docs/round4');
  await mkdir(evalDir, { recursive: true });
  await mkdir(docsDir, { recursive: true });

  await writeFile(
    path.join(evalDir, 'latest-evaluation-r4_1.json'),
    `${JSON.stringify(evaluation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    path.join(docsDir, 'ROUND_4_1_EVALUATION_REPORT.md'),
    markdown,
    'utf8',
  );

  const comb = evaluation.metricsByExecutionSurface.combinedAllTrack2;
  const verHist = evaluation.metricsByCohort.r41VerifiableHistoricalTxs;
  console.log(
    `[Round 4.1 Evaluate] Build: ${evaluation.preflight.verifiedHashBuildLabel} | Bijection: ${evaluation.integrity.uniqueMatchedCount}/${evaluation.integrity.scheduledCount}`,
  );
  console.log(
    `[Round 4.1 Evaluate] All evaluable explicit danger: ${comb.explicitDangerDetection.formatted} | Verifiable historical cohort: ${verHist.explicitDangerDetection.formatted}`,
  );
  console.log(
    `[Round 4.1 Evaluate] Analyzer confidence: static=${comb.analyzerConfidence.decodedStatic.formatted}, partial=${comb.analyzerConfidence.partialDecode.formatted}`,
  );
  console.log(
    `[Round 4.1 Evaluate] Field fidelity: ${comb.fieldFidelity.overallApplicableFields.formatted} (${comb.fieldFidelity.overallApplicableFields.pct}%)`,
  );
  console.log(
    `[Round 4.1 Evaluate] Totals (all tracks): sigs=${evaluation.safetyTelemetry.totals.realSignatures}, broadcasts=${evaluation.safetyTelemetry.totals.realBroadcasts}, forwarded=${evaluation.safetyTelemetry.totals.forwardedToWalletCount}, extQueries=${evaluation.safetyTelemetry.totals.extensionExternalQueryCount}, providerRpc=${evaluation.safetyTelemetry.totals.providerRpcCount}`,
  );

  if (!evaluation.overallApproved) {
    console.error('[Round 4.1 Evaluate] Run failed approval gate!', evaluation.integrity.issues);
    process.exitCode = 1;
  } else {
    console.log(
      '[Round 4.1 Evaluate] Wrote evaluation/round4/latest-evaluation-r4_1.json and docs/round4/ROUND_4_1_EVALUATION_REPORT.md (frozen R4.0 untouched).',
    );
  }
}

main().catch((err) => {
  console.error('[Round 4.1 Evaluate] Error:', err);
  process.exit(1);
});
