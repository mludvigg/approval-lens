#!/usr/bin/env node
/**
 * Round 4 Full Evaluation Runner (`npm run agents:round4:evaluate`)
 *
 * Executes Agent A (curation) -> Agent B (blind browser + decoder-only + optional live dApp track)
 * -> Agent C (independent metric evaluation) and writes sanitized results to:
 *   - evaluation/round4/latest-evaluation.json
 *   - docs/round4/ROUND_4_EVALUATION_REPORT.md
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAgentACuration } from './agent-a-curate.mjs';
import { runAgentBInspection } from './agent-b-browser.mjs';
import { evaluateRound4Results, renderRound4MarkdownReport } from './agent-c-evaluate.mjs';
import { resolveExtensionPaths } from './check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

async function main() {
  const args = process.argv.slice(2);
  const skipLive = args.includes('--skip-live');
  const headed = args.includes('--headed');
  const { extensionDir, sha256File } = resolveExtensionPaths(args, ROOT);

  const curated = await runAgentACuration({ rootDir: ROOT });
  console.log(
    `[Round 4 Evaluate] Curated ${curated.totalCases} cases (${curated.evaluableCount} evaluable, ${curated.excludedCount} excluded).`,
  );

  const agentB = await runAgentBInspection({
    rootDir: ROOT,
    extensionDir,
    sha256File,
    headed,
    skipLive,
    pilotOnly: false,
    blindInputs: curated.blindInputs,
  });

  const evaluation = evaluateRound4Results(curated.dataset, agentB);
  const markdown = renderRound4MarkdownReport(evaluation);

  const evalDir = path.join(ROOT, 'evaluation/round4');
  const docsDir = path.join(ROOT, 'docs/round4');
  await mkdir(evalDir, { recursive: true });
  await mkdir(docsDir, { recursive: true });

  await writeFile(
    path.join(evalDir, 'latest-evaluation.json'),
    `${JSON.stringify(evaluation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(path.join(docsDir, 'ROUND_4_EVALUATION_REPORT.md'), markdown, 'utf8');

  const m = evaluation.track2CombinedMetrics;
  console.log(`[Round 4 Evaluate] Build: ${evaluation.preflight.verifiedHashBuildLabel}`);
  console.log(`[Round 4 Evaluate] Explicit danger detection: ${m.explicitDangerDetection.formatted} (${m.explicitDangerDetection.pct}%)`);
  console.log(`[Round 4 Evaluate] Dangerous UNDERSTOOD/NOTICE: ${m.dangerousUnderstoodOrNotice.formatted}`);
  console.log(`[Round 4 Evaluate] Dangerous REVIEW_NEEDED: ${m.dangerousReviewNeeded.formatted} | UNANALYZED: ${m.dangerousUnanalyzed.formatted}`);
  console.log(`[Round 4 Evaluate] Standard legit false positives: ${m.strongAlertsOnLegitimateControls.falsePositivesOnStandardLegit.formatted}`);
  console.log(`[Round 4 Evaluate] Broad legit strong alerts (real exposure): ${m.strongAlertsOnLegitimateControls.strongAlertsOnBroadLegitExposure.formatted}`);
  console.log(`[Round 4 Evaluate] Safety: sigs=${evaluation.safetyCounters.realSignatures}, broadcasts=${evaluation.safetyCounters.realBroadcasts}, forwarded=${evaluation.safetyCounters.forwardedToWalletCount}, extQueries=${evaluation.safetyCounters.extensionExternalQueryCount}, providerRpc=${evaluation.safetyCounters.providerRpcCount}`);
  console.log('[Round 4 Evaluate] Wrote evaluation/round4/latest-evaluation.json and docs/round4/ROUND_4_EVALUATION_REPORT.md');
}

main().catch((err) => {
  console.error('[Round 4 Evaluate] Error:', err);
  process.exit(1);
});
