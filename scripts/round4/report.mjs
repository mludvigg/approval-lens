#!/usr/bin/env node
/**
 * Round 4.1 Report Regenerator (`npm run agents:round4:report`)
 *
 * Re-renders docs/round4/ROUND_4_1_EVALUATION_REPORT.md from frozen
 * evaluation/round4/latest-evaluation-r4_1.json without touching frozen R4.0 files.
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderRound41MarkdownReport } from './r4_1-agent-c-evaluate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

async function main() {
  const inputPath = path.join(ROOT, 'evaluation/round4/latest-evaluation-r4_1.json');
  const raw = await readFile(inputPath, 'utf8');
  const evaluation = JSON.parse(raw);
  const markdown = renderRound41MarkdownReport(evaluation);

  const docsDir = path.join(ROOT, 'docs/round4');
  await mkdir(docsDir, { recursive: true });
  const outPath = path.join(docsDir, 'ROUND_4_1_EVALUATION_REPORT.md');
  await writeFile(outPath, markdown, 'utf8');
  console.log(`[Round 4.1 Report] Regenerated ${path.relative(ROOT, outPath)} from frozen R4.1 JSON.`);
}

main().catch((err) => {
  console.error('[Round 4.1 Report] Error:', err);
  process.exit(1);
});
