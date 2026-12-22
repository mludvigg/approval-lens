#!/usr/bin/env node
/**
 * Round 4.1.1 Prerequisite & Integrity Checker (`npm run agents:round4:check`)
 *
 * Works cleanly both in the dev checkout and in a fresh GitHub commit ZIP
 * (using tracked evaluation/round4/hashes/mainnet-9a806c86.sha256 and
 * dist-mainnet/ or chrome-mainnet/ without depending on gitignored folders).
 */

import { existsSync } from 'node:fs';
import { access, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ROUND4_REFERENCE_BUILD_ID,
  validateCuratedDataset,
  verifyExtensionBuildHashes,
} from './schema.mjs';
import { validateCuratedDatasetR41 } from './r4_1-schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

export function resolveExtensionPaths(args = [], rootDir = ROOT) {
  const extIdx = args.indexOf('--extension-dir');
  const hashIdx = args.indexOf('--sha256-file');

  let extensionDir;
  if (extIdx !== -1 && args[extIdx + 1]) {
    extensionDir = path.resolve(args[extIdx + 1]);
  } else {
    const candidates = [
      path.join(rootDir, 'chrome-mainnet'),
      path.join(rootDir, 'report-previews/round-4-9a806c86/chrome-mainnet'),
      path.join(rootDir, 'dist-mainnet'),
    ];
    extensionDir = candidates.find((p) => existsSync(p)) ?? candidates[2];
  }

  let sha256File;
  if (hashIdx !== -1 && args[hashIdx + 1]) {
    sha256File = path.resolve(args[hashIdx + 1]);
  } else {
    const hashCandidates = [
      path.join(rootDir, 'evaluation/round4/hashes/mainnet-9a806c86.sha256'),
      path.join(rootDir, 'hashes/mainnet-9a806c86.sha256'),
      path.join(rootDir, 'report-previews/round-4-9a806c86/hashes/mainnet-9a806c86.sha256'),
    ];
    sha256File = hashCandidates.find((p) => existsSync(p)) ?? hashCandidates[0];
  }

  return { extensionDir, sha256File };
}

export async function runRound4Check(options = {}) {
  const rootDir = options.rootDir ?? ROOT;
  const { extensionDir, sha256File } =
    options.extensionDir && options.sha256File
      ? { extensionDir: options.extensionDir, sha256File: options.sha256File }
      : resolveExtensionPaths(options.args ?? [], rootDir);

  const report = {
    checkedAt: new Date().toISOString(),
    host: {
      platform: os.platform(),
      arch: os.arch(),
      release: os.release(),
      isLinuxVmCandidate: os.platform() === 'linux',
    },
    zeroSecretsMode: {
      dotEnvLoaded: false,
      requiresPrivateKey: false,
      requiresLlmApiKey: false,
    },
    resolvedPaths: {
      extensionDir: path.relative(rootDir, extensionDir) || '.',
      sha256File: path.relative(rootDir, sha256File) || '.',
    },
    extensionBuild: null,
    datasetR40Frozen: null,
    datasetR41: null,
    playwrightInstalled: false,
    ok: false,
  };

  try {
    await access(extensionDir);
    await access(sha256File);
    report.extensionBuild = await verifyExtensionBuildHashes(extensionDir, sha256File);
  } catch (err) {
    report.extensionBuild = {
      verified: false,
      expectedBuildId: ROUND4_REFERENCE_BUILD_ID,
      effectiveBuildLabel: 'MISSING_REFERENCE_EXTENSION',
      matchedFiles: 0,
      totalFiles: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  try {
    const raw40 = await readFile(path.join(rootDir, 'evaluation/round4/curated-cases.json'), 'utf8');
    const parsed40 = JSON.parse(raw40);
    const val40 = validateCuratedDataset(parsed40);
    report.datasetR40Frozen = {
      valid: val40.valid,
      totalCases: parsed40.cases.length,
      errors: val40.errors,
    };
  } catch (err) {
    report.datasetR40Frozen = {
      valid: false,
      totalCases: 0,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  try {
    const raw41 = await readFile(
      path.join(rootDir, 'evaluation/round4/curated-cases-r4_1.json'),
      'utf8',
    );
    const parsed41 = JSON.parse(raw41);
    const val41 = validateCuratedDatasetR41(parsed41);
    const evaluable = parsed41.cases.filter((c) => c.evaluableInPrimary).length;
    const verifiableHist = parsed41.cases.filter(
      (c) => c.sampleCohort === 'R4_1_VERIFIABLE_HISTORICAL',
    ).length;
    report.datasetR41 = {
      valid: val41.valid,
      totalCases: parsed41.cases.length,
      evaluableCases: evaluable,
      excludedCases: parsed41.cases.length - evaluable,
      verifiableHistoricalCases: verifiableHist,
      errors: val41.errors,
    };
  } catch (err) {
    report.datasetR41 = {
      valid: false,
      totalCases: 0,
      evaluableCases: 0,
      excludedCases: 0,
      verifiableHistoricalCases: 0,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  try {
    const pw = await import('@playwright/test');
    report.playwrightInstalled = Boolean(pw.chromium);
  } catch {
    report.playwrightInstalled = false;
  }

  report.ok = Boolean(
    report.extensionBuild?.verified &&
      report.datasetR40Frozen?.valid &&
      report.datasetR41?.valid &&
      report.playwrightInstalled,
  );

  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runRound4Check({ args: process.argv.slice(2) })
    .then((report) => {
      console.log('=== Approval Lens · Round 4.1.1 Prerequisite Check ===');
      console.log(`Host:                ${report.host.platform} (${report.host.arch})`);
      console.log(
        `Zero-secrets:        .env loaded = ${report.zeroSecretsMode.dotEnvLoaded}, wallet keys = none, LLM = none`,
      );
      console.log(
        `Reference build:     ${report.extensionBuild.effectiveBuildLabel} (${report.extensionBuild.matchedFiles}/${report.extensionBuild.totalFiles} files verified from ${report.resolvedPaths.extensionDir})`,
      );
      console.log(
        `Frozen R4.0 dataset: ${report.datasetR40Frozen.valid ? 'PRESERVED & VALID' : 'INVALID'} (${report.datasetR40Frozen.totalCases} cases)`,
      );
      console.log(
        `R4.1 dataset:        ${report.datasetR41.valid ? 'VALID' : 'INVALID'} (${report.datasetR41.totalCases} total: ${report.datasetR41.evaluableCases} evaluable, ${report.datasetR41.excludedCases} excluded, ${report.datasetR41.verifiableHistoricalCases} verifiable historical txs)`,
      );
      console.log(`Playwright:          ${report.playwrightInstalled ? 'AVAILABLE' : 'MISSING'}`);
      if (!report.ok) {
        if (report.extensionBuild.error) console.error('Build error:', report.extensionBuild.error);
        if (report.datasetR40Frozen.errors?.length) console.error('R4.0 errors:', report.datasetR40Frozen.errors);
        if (report.datasetR41.errors?.length) console.error('R4.1 errors:', report.datasetR41.errors);
        process.exitCode = 1;
      } else {
        console.log('Status:              READY');
      }
    })
    .catch((err) => {
      console.error('[round4:check] Fatal error:', err);
      process.exit(1);
    });
}
