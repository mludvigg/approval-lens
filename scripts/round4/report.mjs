#!/usr/bin/env node
/**
 * Round 4 Report Regenerator (`npm run agents:round4:report`)
 *
 * Re-renders docs/round4/ROUND_4_EVALUATION_REPORT.md from the frozen sanitized
 * evaluation/round4/latest-evaluation.json without making any network calls.
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderRound4MarkdownReport } from './agent-c-evaluate.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

async function main() {
  const inputPath = path.join(ROOT, 'evaluation/round4/latest-evaluation.json');
  const raw = await readFile(inputPath, 'utf8');
  const evaluation = JSON.parse(raw);
  const markdown = renderRound4MarkdownReport(evaluation);

  const docsDir = path.join(ROOT, 'docs/round4');
  await mkdir(docsDir, { recursive: true });
  const outPath = path.join(docsDir, 'ROUND_4_EVALUATION_REPORT.md');
  await writeFile(outPath, markdown, 'utf8');
  console.log(`[Round 4 Report] Regenerated ${path.relative(ROOT, outPath)} from frozen JSON.`);
}

main().catch((err) => {
  console.error('[Round 4 Report] Error:', err);
  process.exit(1);
});
