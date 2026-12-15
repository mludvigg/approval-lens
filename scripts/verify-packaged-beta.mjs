#!/usr/bin/env node
/**
 * Approval Lens — Packaged Restricted-Beta Fresh-Profile Verifier (`npm run verify:beta`)
 *
 * 1. Verifies `release/approval-lens-v<version>.zip` exists, matches `release/SHA256SUMS.txt`,
 *    and is byte-for-byte reproducible across a second `package:beta` invocation.
 * 2. Extracts the ZIP archive using system `unzip` into a clean temporary folder.
 * 3. Launches Chromium with a completely fresh temporary user profile loading ONLY the unzipped
 *    release archive (offline host-resolver rules except `127.0.0.1`).
 * 4. Validates first-run disposable Sepolia wallet onboarding, Sepolia transaction approval,
 *    and Ethereum Mainnet (`0x1`) policy hard-blocking end-to-end.
 */

import { chromium } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const releaseDir = resolve(rootDir, 'release');

function assert(cond, msg) {
  if (!cond) throw new Error(`[verify:beta failed] ${msg}`);
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function startLocalHarnessServer() {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>RC Fresh Profile Harness</title></head><body><h1>Approval Lens RC Harness</h1></body></html>');
  });
  return new Promise((resolvePromise) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolvePromise({
        server,
        url: `http://127.0.0.1:${addr.port}`,
      });
    });
  });
}

async function main() {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8'));
  const zipFilename = `approval-lens-v${pkg.version}.zip`;
  const zipPath = resolve(releaseDir, zipFilename);
  const sumsPath = resolve(releaseDir, 'SHA256SUMS.txt');

  // 1. Run package:beta twice and verify byte-for-byte deterministic SHA-256 reproducibility
  execFileSync(process.execPath, [resolve(rootDir, 'scripts/package-beta.mjs')], {
    cwd: rootDir,
    stdio: 'inherit',
  });
  assert(existsSync(zipPath) && existsSync(sumsPath), 'Release ZIP or SHA256SUMS.txt missing');
  const firstHash = sha256File(zipPath);

  const sumsLine = readFileSync(sumsPath, 'utf8').trim();
  assert(
    sumsLine === `${firstHash}  ${zipFilename}`,
    `SHA256SUMS.txt mismatch: "${sumsLine}" !== "${firstHash}  ${zipFilename}"`,
  );

  execFileSync(process.execPath, [resolve(rootDir, 'scripts/package-beta.mjs')], {
    cwd: rootDir,
    stdio: 'pipe',
  });
  const secondHash = sha256File(zipPath);
  assert(
    firstHash === secondHash,
    `Non-deterministic ZIP archive detected: ${firstHash} !== ${secondHash}`,
  );
  console.log(`✓ Verified deterministic ZIP reproducibility (SHA-256: ${firstHash})`);

  // 2. Extract the release ZIP into an isolated temp directory and boot a completely fresh Chrome profile
  const unpackedDir = mkdtempSync(join(os.tmpdir(), 'al-rc-unpacked-'));
  const freshProfileDir = mkdtempSync(join(os.tmpdir(), 'al-rc-profile-'));
  const { server, url: harnessUrl } = await startLocalHarnessServer();
  let context;

  try {
    execFileSync('unzip', ['-q', zipPath, '-d', unpackedDir]);
    const unpackedManifest = JSON.parse(
      readFileSync(join(unpackedDir, 'manifest.json'), 'utf8'),
    );
    assert(
      unpackedManifest.name === 'Approval Lens — Sepolia Closed Beta',
      'Unpacked manifest name mismatch',
    );

    context = await chromium.launchPersistentContext(freshProfileDir, {
      channel: 'chromium',
      headless: true,
      locale: 'en-US',
      args: [
        '--disable-background-networking',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        `--disable-extensions-except=${unpackedDir}`,
        `--load-extension=${unpackedDir}`,
      ],
    });

    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
    const extBase = `chrome-extension://${new URL(worker.url()).host}`;

    // 3. Fresh-profile Popup Onboarding Check (Warm Oat Daytime default)
    const popup = await context.newPage();
    await popup.goto(`${extBase}/popup.html`);
    const continueBtn = popup.getByRole('button', { name: 'Continue', exact: true });
    await continueBtn.waitFor({ state: 'visible' });
    assert(await continueBtn.isDisabled(), 'Continue button must start disabled before acknowledgment');

    const themeAttr = await popup.evaluate(() =>
      document.documentElement.getAttribute('data-theme'),
    );
    assert(themeAttr === 'light', `Default first-run theme must be light, got ${themeAttr}`);

    await popup.getByRole('checkbox', { name: /disposable Sepolia/i }).check();
    await continueBtn.click();
    await popup.locator('.protection-title').waitFor({ state: 'visible' });
    const protectionText = await popup.locator('.protection-title').textContent();
    assert(
      protectionText?.includes('Sepolia'),
      `Expected Sepolia protection title after onboarding, got "${protectionText}"`,
    );

    // 4. Verify Sepolia transaction approval vs. Mainnet (0x1) hard policy block in fresh profile
    const dapp = await context.newPage();
    await dapp.goto(harnessUrl);
    await dapp.evaluate(() => {
      let chain = '0xaa36a7';
      const account = '0x' + '1'.repeat(40);
      window.__rcState = {
        forwarded: 0,
        setChain(next) {
          chain = next;
        },
        async sendTx() {
          try {
            return String(
              await window.ethereum.request({
                method: 'eth_sendTransaction',
                params: [{ from: account, to: '0x' + '3'.repeat(40), value: '0x1' }],
              }),
            );
          } catch (err) {
            return String(err.code ?? 'ERR');
          }
        },
      };
      window.ethereum = {
        async request({ method }) {
          if (method === 'eth_chainId') return chain;
          if (method === 'eth_accounts') return [account];
          window.__rcState.forwarded += 1;
          return '0x' + 'aa'.repeat(32);
        },
      };
    });

    // 4a. Sepolia transaction allowed once
    const sepoliaPopupPromise = context.waitForEvent('page');
    const sepoliaOutcomePromise = dapp.evaluate(() => window.__rcState.sendTx());
    const sepoliaReview = await sepoliaPopupPromise;
    await sepoliaReview.waitForURL(`${extBase}/review.html?id=*`);
    await sepoliaReview.getByRole('button', { name: 'Proceed to wallet' }).click();
    const sepoliaOutcome = await sepoliaOutcomePromise;
    assert(sepoliaOutcome.startsWith('0xaa'), `Expected Sepolia tx hash, got ${sepoliaOutcome}`);
    assert(
      (await dapp.evaluate(() => window.__rcState.forwarded)) === 1,
      'Expected exactly 1 forwarded Sepolia request',
    );

    // 4b. Mainnet (0x1) transaction hard-blocked by Closed Beta policy
    await dapp.evaluate(() => window.__rcState.setChain('0x1'));
    const mainnetPopupPromise = context.waitForEvent('page');
    const mainnetOutcomePromise = dapp.evaluate(() => window.__rcState.sendTx());
    const mainnetReview = await mainnetPopupPromise;
    await mainnetReview.waitForURL(`${extBase}/review.html?id=*`);

    const alertText = await mainnetReview.getByRole('alert').textContent();
    assert(alertText?.includes('Sepolia'), `Expected Sepolia policy alert, got "${alertText}"`);
    const proceedCount = await mainnetReview
      .getByRole('button', { name: 'Proceed to wallet' })
      .count();
    assert(proceedCount === 0, 'Proceed to wallet must not be rendered on non-Sepolia requests');

    await mainnetReview.getByRole('button', { name: /Block request/ }).click();
    const mainnetOutcome = await mainnetOutcomePromise;
    assert(mainnetOutcome === '4001', `Expected 4001 on blocked Mainnet tx, got ${mainnetOutcome}`);
    assert(
      (await dapp.evaluate(() => window.__rcState.forwarded)) === 1,
      'Mainnet request must never reach the underlying wallet',
    );

    console.log(
      '✓ Verified fresh Chrome profile installation from unzipped release archive (onboarding, Sepolia handoff, and Mainnet hard-block)',
    );
  } finally {
    await context?.close().catch(() => {});
    server.close();
    rmSync(unpackedDir, { recursive: true, force: true });
    rmSync(freshProfileDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
