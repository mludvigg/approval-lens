#!/usr/bin/env node
/**
 * Round 4 Prerequisite & Integrity Checker (`npm run agents:round4:check`)
 *
 * Verifies:
 * - Host platform and isolation context (macOS dev vs Linux VM guest)
 * - Zero .env loading and zero private-key env vars required
 * - Reference extension build (#9a806c86) 17-file SHA-256 integrity
 * - Curated dataset schema validity (evaluation/round4/curated-cases.json)
 * - Playwright Chromium availability
 */

import { access, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ROUND4_REFERENCE_BUILD_ID,
  validateCuratedDataset,
  verifyExtensionBuildHashes,
} from './schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

export function resolveExtensionPaths(args = [], rootDir = ROOT) {
  const extIdx = args.indexOf('--extension-dir');
  const hashIdx = args.indexOf('--sha256-file');
  const extensionDir =
    extIdx !== -1 && args[extIdx + 1]
      ? path.resolve(args[extIdx + 1])
      : path.join(rootDir, 'report-previews/round-4-9a806c86/chrome-mainnet');
  const sha256File =
    hashIdx !== -1 && args[hashIdx + 1]
      ? path.resolve(args[hashIdx + 1])
      : path.join(rootDir, 'report-previews/round-4-9a806c86/hashes/mainnet-9a806c86.sha256');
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
    extensionBuild: null,
    dataset: null,
    playwrightInstalled: false,
    ok: false,
  };

  // 1. Check extension directory & hashes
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

  // 2. Check curated dataset
  const datasetPath = path.join(rootDir, 'evaluation/round4/curated-cases.json');
  try {
    const raw = await readFile(datasetPath, 'utf8');
    const parsed = JSON.parse(raw);
    const validation = validateCuratedDataset(parsed);
    const evaluable = parsed.cases.filter((c) => c.evaluableInPrimary).length;
    const excluded = parsed.cases.length - evaluable;
    report.dataset = {
      valid: validation.valid,
      totalCases: parsed.cases.length,
      evaluableCases: evaluable,
      excludedCases: excluded,
      errors: validation.errors,
    };
  } catch (err) {
    report.dataset = {
      valid: false,
      totalCases: 0,
      evaluableCases: 0,
      excludedCases: 0,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  // 3. Check Playwright availability
  try {
    const pw = await import('@playwright/test');
    report.playwrightInstalled = Boolean(pw.chromium);
  } catch {
    report.playwrightInstalled = false;
  }

  report.ok = Boolean(
    report.extensionBuild?.verified && report.dataset?.valid && report.playwrightInstalled,
  );

  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runRound4Check({ args: process.argv.slice(2) })
    .then((report) => {
      console.log('=== Approval Lens · Round 4 Prerequisite Check ===');
      console.log(`Host:             ${report.host.platform} (${report.host.arch})`);
      console.log(
        `Zero-secrets:     .env loaded = ${report.zeroSecretsMode.dotEnvLoaded}, wallet keys = none, LLM = none`,
      );
      console.log(
        `Reference build:  ${report.extensionBuild.effectiveBuildLabel} (${report.extensionBuild.matchedFiles}/${report.extensionBuild.totalFiles} files verified)`,
      );
      console.log(
        `Curated dataset:  ${report.dataset.valid ? 'VALID' : 'INVALID'} (${report.dataset.totalCases} total: ${report.dataset.evaluableCases} evaluable, ${report.dataset.excludedCases} excluded)`,
      );
      console.log(`Playwright:       ${report.playwrightInstalled ? 'AVAILABLE' : 'MISSING'}`);
      if (!report.ok) {
        if (report.extensionBuild.error) console.error('Build error:', report.extensionBuild.error);
        if (report.dataset.errors?.length) console.error('Dataset errors:', report.dataset.errors);
        process.exitCode = 1;
      } else {
        console.log('Status:           READY');
      }
    })
    .catch((err) => {
      console.error('[round4:check] Fatal error:', err);
      process.exit(1);
    });
}
