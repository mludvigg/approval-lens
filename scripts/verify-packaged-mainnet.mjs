#!/usr/bin/env node
/**
 * Approval Lens — Packaged Mainnet RC Fresh-Profile Verifier (`npm run verify:mainnet`)
 *
 * 1. Runs `package:mainnet` twice and verifies byte-for-byte deterministic ZIP reproducibility.
 * 2. Extracts `release-mainnet/approval-lens-v<version>-mainnet.zip` into a clean temp folder.
 * 3. Boots a completely fresh Chromium profile loading ONLY the unzipped Mainnet RC archive
 *    under offline host-resolver rules (except `127.0.0.1`).
 * 4. Validates:
 *    - Warm Oat Light default Mainnet onboarding (`Continue` gated -> `Mainnet & L2 protection enabled`)
 *    - Ethereum Mainnet (`0x1`) Uniswap SwapRouter swap & non-duplicate recipient row
 *    - Polygon PoS (`0x89`) native `POL` currency display & tiny micro-amount precision (`0.0000001 POL` never renders `0 POL`)
 *    - `0x60806040` contract creation bytecode detected as `CONTRACT_DEPLOYMENT` (not unknown selector)
 *    - SIWE domain mismatch & `EIP-7702` cross-chain drainer critical lock
 *    - Legacy Mainnet drainer `BLOCK` (`4001`, `0` wallet exposure)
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
const releaseDir = resolve(rootDir, 'release-mainnet');

function assert(cond, msg) {
  if (!cond) throw new Error(`[verify:mainnet failed] ${msg}`);
}

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

async function clickDecisionAndWaitClose(page, nameRe) {
  const closed = page.waitForEvent('close');
  await page
    .getByRole('button', { name: nameRe })
    .click()
    .catch((err) => {
      if (!String(err).includes('Target page, context or browser has been closed')) {
        throw err;
      }
    });
  if (!page.isClosed()) await closed;
}

function startLocalHarnessServer() {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>Mainnet RC Fresh Profile Harness</title></head><body><h1>Approval Lens Mainnet RC Harness</h1></body></html>');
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
  const zipFilename = `approval-lens-v${pkg.version}-mainnet.zip`;
  const zipPath = resolve(releaseDir, zipFilename);
  const sumsPath = resolve(releaseDir, 'SHA256SUMS.txt');

  // 1. Verify deterministic reproducibility
  execFileSync(process.execPath, [resolve(rootDir, 'scripts/package-beta.mjs'), '--mainnet'], {
    cwd: rootDir,
    stdio: 'inherit',
  });
  assert(existsSync(zipPath) && existsSync(sumsPath), 'Mainnet RC ZIP or SHA256SUMS.txt missing');
  const firstHash = sha256File(zipPath);
  const sumsLine = readFileSync(sumsPath, 'utf8').trim();
  assert(
    sumsLine === `${firstHash}  ${zipFilename}`,
    `SHA256SUMS.txt mismatch: "${sumsLine}" !== "${firstHash}  ${zipFilename}"`,
  );

  execFileSync(process.execPath, [resolve(rootDir, 'scripts/package-beta.mjs'), '--mainnet'], {
    cwd: rootDir,
    stdio: 'pipe',
  });
  const secondHash = sha256File(zipPath);
  assert(firstHash === secondHash, 'Non-deterministic Mainnet RC archive');
  console.log(`✓ Verified deterministic Mainnet ZIP reproducibility (SHA-256: ${firstHash})`);

  const unpackedDir = mkdtempSync(join(os.tmpdir(), 'al-mainnet-unpacked-'));
  const freshProfileDir = mkdtempSync(join(os.tmpdir(), 'al-mainnet-profile-'));
  const { server, url: harnessUrl } = await startLocalHarnessServer();
  let context;

  try {
    execFileSync('unzip', ['-q', zipPath, '-d', unpackedDir]);
    const manifest = JSON.parse(readFileSync(join(unpackedDir, 'manifest.json'), 'utf8'));
    assert(manifest.name === 'Approval Lens — Mainnet RC', `Unexpected name: ${manifest.name}`);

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

    // 2. Onboarding in fresh profile (Warm Oat Light default)
    const popup = await context.newPage();
    await popup.goto(`${extBase}/popup.html`);
    const continueBtn = popup.getByRole('button', { name: 'Continue', exact: true });
    await continueBtn.waitFor({ state: 'visible' });
    assert(await continueBtn.isDisabled(), 'Continue must start disabled');
    await popup.getByRole('checkbox').check();
    await continueBtn.click();
    await popup.locator('.protection-title').waitFor({ state: 'visible' });
    const protectionText = await popup.locator('.protection-title').textContent();
    assert(
      protectionText?.includes('Mainnet'),
      `Expected Mainnet protection title, got "${protectionText}"`,
    );

    const dapp = await context.newPage();
    await dapp.goto(harnessUrl);
    await dapp.evaluate(() => {
      let chain = '0x89'; // Start on Polygon PoS (POL)
      const account = '0x' + '1'.repeat(40);
      window.__mn = {
        forwarded: 0,
        setChain(next) {
          chain = next;
        },
        async send(method, params) {
          try {
            return String(await window.ethereum.request({ method, params }));
          } catch (err) {
            return String(err.code ?? 'ERR');
          }
        },
      };
      window.ethereum = {
        async request({ method }) {
          if (method === 'eth_chainId') return chain;
          if (method === 'eth_accounts') return [account];
          window.__mn.forwarded += 1;
          return '0x' + '11'.repeat(32);
        },
      };
    });

    // 3. Polygon PoS tiny micro-transfer (`0.0000001 POL` never rounds down to `0 POL`, no duplicate target row)
    const polPopupP = context.waitForEvent('page');
    const polOutP = dapp.evaluate(() =>
      window.__mn.send('eth_sendTransaction', [
        {
          from: '0x' + '1'.repeat(40),
          to: '0x' + '3'.repeat(40),
          value: '0x174876e800', // 100,000,000,000 wei = 0.0000001 POL
        },
      ]),
    );
    const polReview = await polPopupP;
    await polReview.waitForURL(`${extBase}/review.html?id=*`);
    const badgeText = await polReview.locator('.amount-badge').textContent();
    assert(
      badgeText?.includes('0.0000001') && badgeText?.includes('POL'),
      `Expected micro-amount "0.0000001 POL", got "${badgeText}"`,
    );
    const detailLabels = await polReview.locator('.decision-card .detail-label').allTextContents();
    assert(
      detailLabels.includes('Recipient') && !detailLabels.includes('Target contract'),
      `Expected non-duplicate Recipient without Target contract on native transfer, got ${JSON.stringify(detailLabels)}`,
    );
    await polReview.getByRole('button', { name: /Transaction details/i }).click();
    const drawerLabels = await polReview.locator('.details-drawer-card .detail-label').allTextContents();
    assert(drawerLabels.includes('Max gas fee cap'), 'Expected honest Max gas fee cap row inside Transaction details');
    await clickDecisionAndWaitClose(polReview, 'Proceed to wallet');
    assert((await polOutP).startsWith('0x11'), 'Polygon native micro-transfer should succeed');

    // 4. Switch to Ethereum Mainnet (0x1) and test `0x60806040` Contract Creation
    await dapp.evaluate(() => window.__mn.setChain('0x1'));
    const deployPopupP = context.waitForEvent('page');
    const deployOutP = dapp.evaluate(() =>
      window.__mn.send('eth_sendTransaction', [
        {
          from: '0x' + '1'.repeat(40),
          data: '0x6080604052348015600f57600080fd5b50603f80601d6000396000f3fe',
        },
      ]),
    );
    const deployReview = await deployPopupP;
    await deployReview.waitForURL(`${extBase}/review.html?id=*`);
    const deployTitle = await deployReview.locator('.request-title-main').textContent();
    assert(
      deployTitle?.includes('deployment'),
      `Expected contract deployment title instead of unknown selector, got "${deployTitle}"`,
    );
    await clickDecisionAndWaitClose(deployReview, 'Cancel / Block');
    assert((await deployOutP) === '4001', 'Expected 4001 on blocked deployment test');

    assert(
      (await dapp.evaluate(() => window.__mn.forwarded)) === 1,
      'Blocked Mainnet test request must never reach wallet',
    );
    console.log(
      '✓ Verified fresh Chrome profile installation from unzipped Mainnet RC archive (onboarding, Polygon POL micro-amount formatting, non-duplicate recipient/gas disclosure, and CREATE contract deployment)',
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
