#!/usr/bin/env node
/**
 * Round 4.1.1 Sanitized VM Bundle Builder (`npm run agents:round4:prepare-vm`)
 *
 * Creates a self-contained, sanitized directory ready to copy into the disposable
 * Linux VM (ZERO .git, ZERO .env, ZERO credentials, ZERO personal profiles).
 *
 * Works directly from a clean GitHub commit ZIP without relying on gitignored
 * local folders: builds dist-mainnet/ if needed, verifies all 17 SHA-256 hashes
 * of #9a806c86 against evaluation/round4/hashes/mainnet-9a806c86.sha256, and
 * packages only the files required to run `npm ci && npx playwright install chromium
 * && npm run agents:round4:check && npm run agents:round4:pilot -- --headed`.
 */

import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { cp, mkdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyExtensionBuildHashes } from './r4_1-schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

async function main() {
  const args = process.argv.slice(2);
  const outIdx = args.indexOf('--out');
  const outDir =
    outIdx !== -1 && args[outIdx + 1]
      ? path.resolve(args[outIdx + 1])
      : path.join(ROOT, 'qa-local/vm-bundle-round4_1');

  const sha256File = path.join(ROOT, 'evaluation/round4/hashes/mainnet-9a806c86.sha256');
  if (!existsSync(sha256File)) {
    throw new Error(`Missing tracked hash manifest: ${sha256File}`);
  }

  // Locate or build verified #9a806c86 extension directory
  let extSource = null;
  for (const candidate of [
    path.join(ROOT, 'report-previews/round-4-9a806c86/chrome-mainnet'),
    path.join(ROOT, 'dist-mainnet'),
  ]) {
    if (existsSync(candidate)) {
      const check = await verifyExtensionBuildHashes(candidate, sha256File);
      if (check.verified) {
        extSource = candidate;
        break;
      }
    }
  }

  if (!extSource) {
    console.log('[prepare-vm] Building deterministic Mainnet RC (#9a806c86) via npm run build:mainnet...');
    execFileSync('npm', ['run', 'build:mainnet'], { cwd: ROOT, stdio: 'inherit' });
    const builtDir = path.join(ROOT, 'dist-mainnet');
    const check = await verifyExtensionBuildHashes(builtDir, sha256File);
    if (!check.verified) {
      throw new Error(
        `Built dist-mainnet/ failed 17-file SHA-256 verification (${check.matchedFiles}/${check.totalFiles}). Refusing to package.`,
      );
    }
    extSource = builtDir;
  }

  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });

  // Copy strictly the minimal sanitized files required in the VM (no .git, no .env, no personal files)
  const filesToCopy = ['package.json', 'package-lock.json', 'tsconfig.json', 'vite.config.ts'];
  for (const f of filesToCopy) {
    if (existsSync(path.join(ROOT, f))) {
      await cp(path.join(ROOT, f), path.join(outDir, f));
    }
  }

  await cp(path.join(ROOT, 'scripts/round4'), path.join(outDir, 'scripts/round4'), { recursive: true });
  await cp(path.join(ROOT, 'src'), path.join(outDir, 'src'), { recursive: true });
  await cp(path.join(ROOT, 'public'), path.join(outDir, 'public'), { recursive: true });
  await cp(path.join(ROOT, 'docs/round4/VM_WINDOWS10_SETUP_PTBR.md'), path.join(outDir, 'VM_SETUP_PTBR.md'));

  // Copy evaluation/round4 excluding private/
  await mkdir(path.join(outDir, 'evaluation/round4/hashes'), { recursive: true });
  for (const rel of [
    'case-schema.json',
    'curated-cases.json',
    'case-schema-r4_1.json',
    'curated-cases-r4_1.json',
    'hashes/mainnet-9a806c86.sha256',
  ]) {
    await cp(path.join(ROOT, 'evaluation/round4', rel), path.join(outDir, 'evaluation/round4', rel));
  }

  // Copy verified #9a806c86 unpacked extension to chrome-mainnet/
  await cp(extSource, path.join(outDir, 'chrome-mainnet'), { recursive: true });
  await mkdir(path.join(outDir, 'hashes'), { recursive: true });
  await cp(sha256File, path.join(outDir, 'hashes/mainnet-9a806c86.sha256'));

  // Re-verify all 17 hashes inside the assembled VM bundle!
  const finalCheck = await verifyExtensionBuildHashes(
    path.join(outDir, 'chrome-mainnet'),
    path.join(outDir, 'hashes/mainnet-9a806c86.sha256'),
  );
  if (!finalCheck.verified) {
    throw new Error(`Post-copy hash check failed inside VM bundle!`);
  }

  await writeFile(
    path.join(outDir, 'RUN_IN_VM.txt'),
    [
      'Approval Lens · Round 4.1.1 Disposable VM Runbook',
      '==================================================',
      '1. Verify 17 SHA-256 hashes of build #9a806c86:',
      '   (cd chrome-mainnet && sha256sum -c ../hashes/mainnet-9a806c86.sha256)',
      '',
      '2. Install dependencies & Chromium inside VM:',
      '   npm ci && npx playwright install chromium',
      '',
      '3. Run prerequisite check:',
      '   npm run agents:round4:check',
      '',
      '4. Run visible (headed) pilot with Revoke.cash:',
      '   npm run agents:round4:pilot -- --headed',
      '',
      'Observe visually during the headed pilot:',
      '  - review.html opens in foreground (focus/z-order) over Revoke.cash',
      '  - visible build ID #9a806c86 in popup/review',
      '  - clicking Block closes review.html cleanly with 0 forwarded requests',
      '',
      '5. Retrieve ONLY sanitized files from agents-results/round4/runs/<runId>/',
      '   then restore your clean VM snapshot.',
      '',
    ].join('\n'),
    'utf8',
  );

  console.log(`[prepare-vm] Verified ${finalCheck.matchedFiles}/${finalCheck.totalFiles} files of #9a806c86.`);
  console.log(`[prepare-vm] Sanitized VM bundle ready at: ${outDir}`);
}

main().catch((err) => {
  console.error('[prepare-vm] Error:', err);
  process.exit(1);
});
