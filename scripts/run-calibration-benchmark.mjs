#!/usr/bin/env node
/**
 * Runs the 4-strata Risk Calibration Benchmark separately from the 64-fixture security baseline
 * and writes docs/CALIBRATION_BENCHMARK.md + benchmarks/calibration-results.json.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

async function main() {
  const vite = await createServer({
    root: ROOT,
    logLevel: 'silent',
    server: { middlewareMode: true },
    appType: 'custom',
  });

  try {
    const mod = await vite.ssrLoadModule('/src/benchmark/calibration.ts');
    const summary = await mod.runCalibrationEvaluation();
    const markdown = mod.renderCalibrationMarkdown(summary);

    const docsDir = path.join(ROOT, 'docs');
    const mdPath = path.join(docsDir, 'CALIBRATION_BENCHMARK.md');
    const jsonDir = path.join(ROOT, 'benchmarks');
    const jsonPath = path.join(jsonDir, 'calibration-results.json');

    await mkdir(docsDir, { recursive: true });
    await mkdir(jsonDir, { recursive: true });
    await writeFile(mdPath, markdown, 'utf8');
    await writeFile(jsonPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

    const defiTotal = summary.rows.filter((r) => r.stratum === 'LEGITIMATE_BROAD_DEFI').length;
    const attackTotal = summary.rows.filter((r) => r.stratum === 'CONFIRMED_DANGEROUS').length;
    console.log(`✓ Evaluated ${summary.totalFixtures} 4-strata calibration fixtures`);
    console.log(`  • All 3D + verdict checks passed: ${summary.passedCount} / ${summary.totalFixtures}`);
    console.log(`  • Broad-permission DeFi calibrated: ${summary.defiCalibrationPassCount} / ${defiTotal}`);
    console.log(`  • Confirmed dangerous misses:       ${summary.attackMissCount} / ${attackTotal}`);
    console.log(`✓ Wrote docs/CALIBRATION_BENCHMARK.md and benchmarks/calibration-results.json`);

    if (summary.passedCount !== summary.totalFixtures || summary.attackMissCount > 0) {
      console.error('✗ Calibration benchmark failure detected!');
      process.exitCode = 1;
    }
  } finally {
    await vite.close();
  }
}

main().catch((err) => {
  console.error('[calibration-benchmark] Error:', err);
  process.exit(1);
});
