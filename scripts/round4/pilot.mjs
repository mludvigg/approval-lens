#!/usr/bin/env node
/**
 * Round 4 Pilot Runner (`npm run agents:round4:pilot`)
 *
 * Runs 5 evaluable historical cases (including legitimate controls) + 1 official dApp check
 * (Revoke.cash) to verify track separation, verified #9a806c86 build loading, zero wallet
 * forwarding, zero real signatures/broadcasts, and sanitized report generation.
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
  const pilotBlindCases = curated.blindInputs.cases.filter((c) => c.pilot).slice(0, 5);
  if (pilotBlindCases.length < 5) {
    throw new Error(`Expected 5 pilot cases, found ${pilotBlindCases.length}`);
  }

  console.log(`[Round 4 Pilot] Running ${pilotBlindCases.length} historical cases + ${skipLive ? '0 (skipped)' : '1'} official dApp check...`);
  const agentB = await runAgentBInspection({
    rootDir: ROOT,
    extensionDir,
    sha256File,
    headed,
    skipLive,
    pilotOnly: true,
    blindInputs: { ...curated.blindInputs, cases: pilotBlindCases },
  });

  const evaluation = evaluateRound4Results(curated.dataset, agentB);
  const markdown = renderRound4MarkdownReport(evaluation);

  const outDir = path.join(ROOT, 'agents-results/round4');
  await mkdir(outDir, { recursive: true });
  await writeFile(path.join(outDir, 'pilot-evaluation.json'), `${JSON.stringify(evaluation, null, 2)}\n`, 'utf8');
  await writeFile(path.join(outDir, 'pilot-report.md'), markdown, 'utf8');

  const m = evaluation.track2CombinedMetrics;
  console.log(`[Round 4 Pilot] Build: ${evaluation.preflight.verifiedHashBuildLabel} (visible: ${evaluation.preflight.visibleBuildId})`);
  console.log(`[Round 4 Pilot] Explicit danger detection: ${m.explicitDangerDetection.formatted}`);
  console.log(`[Round 4 Pilot] Dangerous rated UNDERSTOOD/PERMISSION_NOTICE: ${m.dangerousUnderstoodOrNotice.formatted}`);
  console.log(`[Round 4 Pilot] Real signatures: ${evaluation.safetyCounters.realSignatures} | Broadcasts: ${evaluation.safetyCounters.realBroadcasts} | Forwarded: ${evaluation.safetyCounters.forwardedToWalletCount}`);
  console.log(`[Round 4 Pilot] Extension external queries: ${evaluation.safetyCounters.extensionExternalQueryCount} | Provider RPC: ${evaluation.safetyCounters.providerRpcCount}`);
  console.log('[Round 4 Pilot] Saved sanitized pilot output to agents-results/round4/pilot-evaluation.json');

  if (
    evaluation.safetyCounters.realSignatures !== 0 ||
    evaluation.safetyCounters.realBroadcasts !== 0 ||
    evaluation.safetyCounters.forwardedToWalletCount !== 0 ||
    evaluation.safetyCounters.extensionExternalQueryCount !== 0
  ) {
    console.error('[Round 4 Pilot] Safety invariant violated!');
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error('[Round 4 Pilot] Error:', err);
  process.exit(1);
});
