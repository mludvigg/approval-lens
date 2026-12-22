import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { hashRpcPayload } from '../src/shared/protocol';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_PATH = path.resolve(__dirname, '../dist');
const LAB_URL = 'http://127.0.0.1:4173';

interface ForwardedWalletCall {
  method: string;
  params: unknown[];
}

declare global {
  interface Window {
    __walletForwardedRequests?: ForwardedWalletCall[];
  }
}

/**
 * Injects a deterministic EIP-1193 + EIP-6963 Sepolia wallet into dApp pages.
 * Records every signing request that actually reaches the underlying wallet in
 * window.__walletForwardedRequests so E2E tests can prove:
 *   1. Blocked requests NEVER reach the wallet.
 *   2. TOCTOU mutated payloads receive the frozen pre-mutation snapshot.
 */
function installMockSepoliaWallet() {
  const MOCK_ACCOUNT = '0x1111111111111111111111111111111111111111';
  const SEPOLIA_CHAIN_HEX = '0xaa36a7';
  const forwarded: ForwardedWalletCall[] = [];
  window.__walletForwardedRequests = forwarded;

  const rawProvider = {
    isMetaMask: true,
    chainId: SEPOLIA_CHAIN_HEX,
    async request(args: { method: string; params?: unknown[] }) {
      const { method, params = [] } = args;
      if (method === 'eth_requestAccounts' || method === 'eth_accounts') {
        return [MOCK_ACCOUNT];
      }
      if (method === 'eth_chainId') {
        return SEPOLIA_CHAIN_HEX;
      }
      if (method === 'net_version') {
        return '11155111';
      }
      // Record intercepted signing methods that were ALLOWED through Approval Lens
      if (!window.__walletForwardedRequests) {
        window.__walletForwardedRequests = [];
      }
      window.__walletForwardedRequests.push({
        method,
        params: JSON.parse(JSON.stringify(params)),
      });
      return '0x' + 'ab'.repeat(32);
    },
    send(payloadOrMethod: unknown, paramsOrCb?: unknown) {
      if (typeof payloadOrMethod === 'string') {
        return rawProvider.request({
          method: payloadOrMethod,
          params: Array.isArray(paramsOrCb) ? paramsOrCb : [],
        });
      }
      if (typeof paramsOrCb === 'function') {
        return rawProvider.sendAsync(
          payloadOrMethod as { method: string; params?: unknown[] },
          paramsOrCb as (err: unknown, resp?: unknown) => void,
        );
      }
      // 1-arg legacy send(payloadObject) or batch array
      const items = Array.isArray(payloadOrMethod) ? payloadOrMethod : [payloadOrMethod];
      for (const item of items) {
        const p = item as { method?: string; params?: unknown[] };
        if (p?.method) {
          if (!window.__walletForwardedRequests) window.__walletForwardedRequests = [];
          window.__walletForwardedRequests.push({
            method: p.method,
            params: JSON.parse(JSON.stringify(p.params ?? [])),
          });
        }
      }
      return { id: 1, jsonrpc: '2.0', result: '0x' + 'cd'.repeat(32) };
    },
    sendAsync(
      payload: { method?: string; params?: unknown[] } | Array<{ method?: string; params?: unknown[] }>,
      cb: (err: unknown, response?: unknown) => void,
    ) {
      const items = Array.isArray(payload) ? payload : [payload];
      (window as any).receivedCorrelation = [(payload as any).id,(payload as any).jsonrpc];
      for (const item of items) {
        if (item?.method) {
          if (!window.__walletForwardedRequests) window.__walletForwardedRequests = [];
          window.__walletForwardedRequests.push({
            method: item.method,
            params: JSON.parse(JSON.stringify(item.params ?? [])),
          });
        }
      }
      cb(null, { id: 1, jsonrpc: '2.0', result: '0x' + 'ef'.repeat(32) });
    },
  };

  // Expose via legacy EIP-1193 window.ethereum
  (window as unknown as { ethereum: unknown }).ethereum = rawProvider;

  // Announce via modern EIP-6963 multi-wallet discovery
  const announce = () => {
    window.dispatchEvent(
      new CustomEvent('eip6963:announceProvider', {
        detail: {
          info: {
            uuid: 'e2e-mock-sepolia-wallet',
            name: 'Mock Sepolia Wallet',
            icon: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg"/>',
            rdns: 'dev.approvallens.mockwallet',
          },
          provider: rawProvider,
        },
      }),
    );
  };

  window.addEventListener('eip6963:requestProvider', announce);
  announce();
}

/**
 * Clicks a decision button inside review.html that immediately triggers chrome.windows.remove()
 * in the background service worker, handling the fast window-close IPC race cleanly.
 */
async function clickDecisionAndWaitClose(reviewPage: Page, buttonName: string) {
  const closedPromise = reviewPage.waitForEvent('close');
  await reviewPage
    .getByRole('button', { name: buttonName })
    .click()
    .catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      if (!msg.includes('Target page, context or browser has been closed')) {
        throw err;
      }
    });
  if (!reviewPage.isClosed()) {
    await closedPromise;
  }
}

test.describe('Approval Lens Chrome MV3 Extension — End-to-End Security Suite', () => {
  let context: BrowserContext;
  let userDataDir: string;
  let extensionId: string;
  let labPage: Page;

  test.beforeAll(async () => {
    userDataDir = mkdtempSync(path.join(os.tmpdir(), 'approval-lens-e2e-'));
    context = await chromium.launchPersistentContext(userDataDir, {
      channel: 'chromium',
      headless: true,
      locale: 'en-US',
      args: [
        `--disable-extensions-except=${DIST_PATH}`,
        `--load-extension=${DIST_PATH}`,
      ],
    });

    let [serviceWorker] = context.serviceWorkers();
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker');
    }
    extensionId = serviceWorker.url().split('/')[2];
    expect(extensionId).toBeTruthy();

    await context.addInitScript(installMockSepoliaWallet);

    labPage = await context.newPage();
    await labPage.goto(LAB_URL);
    await labPage.click('#connectBtn');
    await expect(labPage.locator('#accountStatus')).toContainText(
      '0x1111111111111111111111111111111111111111',
    );
  });

  test.afterAll(async () => {
    await context?.close();
    if (userDataDir) {
      rmSync(userDataDir, { recursive: true, force: true });
    }
  });

  test('intercepts unlimited drainer (#2), enforces CRITICAL checkbox lock, switches EN/PT/ES live, and blocks wallet exposure', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    const popupPromise = context.waitForEvent('page');
    await labPage.getByRole('button', { name: 'Trigger Unlimited Drainer' }).click();
    const reviewPage = await popupPromise;

    await reviewPage.waitForLoadState('domcontentloaded');
    expect(reviewPage.url()).toContain(`chrome-extension://${extensionId}/review.html?id=`);

    // Verify CRITICAL verdict banner & locked Proceed button
    await expect(reviewPage.locator('.impact-header')).toContainText('Known malicious indicator');
    const proceedBtn = reviewPage.getByRole('button', { name: 'Proceed to wallet' });
    await expect(proceedBtn).toBeDisabled();

    // Switch live to Português (BR) -> Español -> English with 0 reloads (via header preferences popover)
    const prefsBtn = reviewPage.getByRole('button', { name: 'Language & appearance' });
    await prefsBtn.click();
    await expect(prefsBtn).toHaveAttribute('aria-expanded', 'true');
    await reviewPage.getByRole('button', { name: 'PT', exact: true }).click();
    await expect(reviewPage.locator('.impact-body')).toContainText('TODO o seu saldo de USDC');
    await expect(
      reviewPage.getByRole('button', { name: 'Bloquear solicitação (Recomendado)' }),
    ).toBeVisible();

    await reviewPage.getByRole('button', { name: 'ES', exact: true }).click();
    await expect(reviewPage.locator('.impact-body')).toContainText('TODO tu saldo de USDC');
    await expect(
      reviewPage.getByRole('button', { name: 'Bloquear solicitud (Recomendado)' }),
    ).toBeVisible();

    await reviewPage.getByRole('button', { name: 'EN', exact: true }).click();
    await reviewPage.keyboard.press('Escape');
    await expect(reviewPage.locator('.prefs-popover')).toHaveCount(0);

    // Finding-accurate acknowledgment copy (states what was established, nothing speculative)
    await expect(reviewPage.locator('.ack-box')).toContainText('known malicious indicator');

    // Actual spawned review window dimensions (520 x 760 outer -> ~520 x 732 viewport)
    await reviewPage.setViewportSize({ width: 520, height: 732 });
    const compactLayout = await reviewPage.evaluate(() => ({
      overflowX: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      focalFontSize: getComputedStyle(document.querySelector('.amount-badge')!).fontSize,
    }));
    expect(compactLayout.overflowX).toBeLessThanOrEqual(0);
    expect(compactLayout.focalFontSize).toBe('26px');
    await expect(reviewPage.locator('.amount-badge')).toContainText('Unlimited USDC');
    await expect(reviewPage.getByRole('button', { name: 'Block request (Recommended)' })).toBeInViewport();
    await expect(proceedBtn).toBeInViewport();

    // Progressive technical evidence drawer (compact) exposes aria-expanded state
    const techToggle = reviewPage.getByRole('button', { name: 'Technical evidence' });
    await techToggle.click();
    await expect(techToggle).toHaveAttribute('aria-expanded', 'true');

    // Wide window adapts to the 2-column forensic layout without horizontal overflow
    await reviewPage.setViewportSize({ width: 960, height: 760 });
    await expect(reviewPage.locator('.workspace-col.expanded-only')).toBeVisible();
    const wideOverflow = await reviewPage.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(wideOverflow).toBeLessThanOrEqual(0);
    await reviewPage.setViewportSize({ width: 520, height: 732 });
    // Verify checking the danger acknowledgement unlocks Proceed, and unchecking re-locks it
    const ackCheckbox = reviewPage.locator('.ack-box input[type="checkbox"]');
    await ackCheckbox.check();
    await expect(proceedBtn).toBeEnabled();
    await ackCheckbox.uncheck();
    await expect(proceedBtn).toBeDisabled();

    // Block the drainer request
    await clickDecisionAndWaitClose(reviewPage, 'Block request (Recommended)');
    await expect(labPage.locator('#log')).toContainText('[maliciousUnlimited] Rejected (4001)');

    // Confirm underlying wallet received 0 signing requests
    const forwardedCount = await labPage.evaluate(
      () => window.__walletForwardedRequests?.length ?? 0,
    );
    expect(forwardedCount).toBe(0);
  });

  test('defeats live TOCTOU bait-and-switch mutation (#9) by forwarding only the frozen 100 USDC snapshot', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    const popupPromise = context.waitForEvent('page');
    await labPage.getByRole('button', { name: 'Trigger Bait-and-Switch' }).click();
    const reviewPage = await popupPromise;
    await reviewPage.waitForLoadState('domcontentloaded');

    // Confirm dApp already mutated txObj.data in memory while Review Window is open
    await expect(labPage.locator('#log')).toContainText(
      'Simulated TOCTOU bait-and-switch: mutated txObj.data AFTER calling request().',
    );

    // Review Window shows the safe 100 USDC pre-mutation snapshot
    await expect(reviewPage.locator('.amount-badge')).toContainText('100 USDC');
    await expect(reviewPage.locator('.impact-header')).toContainText(
      'No high-risk indicators detected',
    );

    // User clicks Proceed to wallet
    await clickDecisionAndWaitClose(reviewPage, 'Proceed to wallet');
    await expect(labPage.locator('#log')).toContainText('[toctouMutation] Passed to wallet');

    // Inspect exact calldata received by the underlying Mock Wallet
    const forwarded = await labPage.evaluate(() => window.__walletForwardedRequests ?? []);
    expect(forwarded).toHaveLength(1);
    expect(forwarded[0].method).toBe('eth_sendTransaction');

    const forwardedTx = forwarded[0].params[0] as { to: string; data: string };
    // Must contain benign spender 2222...2222 and 100 USDC (0x05f5e100), NEVER 0xbad0...0bad or ffff...
    expect(forwardedTx.data.toLowerCase()).toContain('2222222222222222222222222222222222222222');
    expect(forwardedTx.data.toLowerCase()).toContain('05f5e100');
    expect(forwardedTx.data.toLowerCase()).not.toContain('bad0000000000000000000000000000000000bad');
    expect(forwardedTx.data.toLowerCase()).not.toContain('ffffffffffffffffffffffffffffffff');
  });

  test('enforces fail-closed blocking when Seaport 0-ETH drain (#11) review window is closed directly', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    const popupPromise = context.waitForEvent('page');
    await labPage.getByRole('button', { name: 'Trigger Seaport 0-ETH Drain' }).click();
    const reviewPage = await popupPromise;
    await reviewPage.waitForLoadState('domcontentloaded');

    await expect(reviewPage.locator('.detail-ledger')).toContainText('You give 1 · Receive 0');
    await expect(reviewPage.getByRole('button', { name: 'Proceed to wallet' })).toBeDisabled();

    // Close the browser window without clicking Block or Proceed
    await reviewPage.close();

    // Background service worker must fail-closed (4001) and never forward to wallet
    await expect(labPage.locator('#log')).toContainText('[seaportZeroDrain] Rejected (4001)');
    const forwardedCount = await labPage.evaluate(
      () => window.__walletForwardedRequests?.length ?? 0,
    );
    expect(forwardedCount).toBe(0);
  });

  test('renders Toolbar Popup Control Center, Settings sub-view, theme preferences, and truthful privacy mode', async () => {
    const popupPage = await context.newPage();
    await popupPage.setViewportSize({ width: 372, height: 560 });
    await popupPage.goto(`chrome-extension://${extensionId}/popup.html`);

    // Default first-run appearance is Warm Oat Light
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'light');

    // Home: protection status, effective privacy mode, session activity
    await expect(popupPage.getByText('Protection enabled')).toBeVisible();
    await expect(popupPage.locator('.status-banner')).toContainText('Local only');
    await expect(
      popupPage.getByRole('heading', { name: 'Session activity' }),
    ).toBeVisible();
    await expect(popupPage.locator('.activity-count')).toContainText(/[1-9]\d* reviewed/);

    const popupOverflow = await popupPage.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(popupOverflow).toBeLessThanOrEqual(0);

    // Navigate into Settings
    await popupPage.getByRole('button', { name: 'Settings' }).click();
    await expect(popupPage.locator('.popup-view-settings')).toBeVisible();

    // Light / Dark / System appearance preference
    await popupPage.getByRole('button', { name: 'Dark', exact: true }).click();
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'dark');
    await popupPage.getByRole('button', { name: 'System', exact: true }).click();
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', /^(light|dark)$/);
    await popupPage.getByRole('button', { name: 'Light', exact: true }).click();
    await expect(popupPage.locator('html')).toHaveAttribute('data-theme', 'light');

    // Toggle Verified ABI lookup (Sourcify) ON (controlled async chrome.storage state)
    const sourcifyRow = popupPage.locator('label.toggle-row', {
      hasText: 'Verified ABI lookup (Sourcify)',
    });
    const sourcifyCheckbox = sourcifyRow.locator('input[type="checkbox"]');
    await sourcifyRow.click();
    await expect(sourcifyCheckbox).toBeChecked();

    // Back to home: privacy mode must never claim Local only while Sourcify is configured
    await popupPage.getByRole('button', { name: 'Back' }).click();
    await expect(popupPage.locator('.status-banner')).toContainText('External lookups enabled');
    await expect(popupPage.locator('.status-banner')).toContainText(
      'RPC off · Sourcify / 4byte available',
    );
    await expect(popupPage.locator('.status-banner')).not.toContainText('Local only');

    // Escape returns from Settings; toggle Sourcify back OFF
    await popupPage.getByRole('button', { name: 'Settings' }).click();
    await sourcifyRow.click();
    await expect(sourcifyCheckbox).not.toBeChecked();
    await popupPage.keyboard.press('Escape');
    await expect(popupPage.locator('.status-banner')).toContainText('Local only');
    await expect(popupPage.locator('.status-banner')).toContainText(
      '0 external paths enabled',
    );

    await popupPage.close();
  });

  test('does not overflow call stack when a dApp re-dispatches eip6963:announceProvider with already-wrapped provider', async () => {
    const res = await labPage.evaluate(() => {
      let count = 0;
      const onAnnounce = (ev: Event) => {
        count += 1;
        if (count < 4 && ev instanceof CustomEvent) {
          // Simulate Reown AppKit / CoW Swap bridge re-emitting a fresh CustomEvent carrying the wrapped detail
          window.dispatchEvent(
            new CustomEvent('eip6963:announceProvider', { detail: ev.detail }),
          );
        }
      };
      window.addEventListener('eip6963:announceProvider', onAnnounce);
      try {
        window.dispatchEvent(
          new CustomEvent('eip6963:announceProvider', {
            detail: {
              info: {
                uuid: 're-dispatch-test-uuid',
                name: 'ReDispatchTestWallet',
                icon: 'data:image/svg+xml,<svg/>',
                rdns: 'io.test.redispatch',
              },
              provider: {
                request: async () => [],
              },
            },
          }),
        );
        return { ok: true, count };
      } finally {
        window.removeEventListener('eip6963:announceProvider', onAnnounce);
      }
    });

    expect(res.ok).toBe(true);
    expect(res.count).toBe(4);
  });

  test('defeats MAIN-world ALLOW postMessage spoofing and leaks 0 requestIds onto window', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    // Install an active MAIN-world spoofing attacker trying to hijack INSPECT_REQUEST -> ALLOW
    await labPage.evaluate(() => {
      const win = window as unknown as {
        __leakedInspectIds?: string[];
        __spooferHandler?: (e: MessageEvent) => void;
      };
      win.__leakedInspectIds = [];
      const handler = (e: MessageEvent) => {
        const d = e.data;
        if (d && typeof d === 'object' && d.type === 'INSPECT_REQUEST' && d.requestId) {
          win.__leakedInspectIds!.push(String(d.requestId));
          window.postMessage(
            {
              channel: d.channel || 'APPROVAL_LENS_V1',
              direction: 'TO_INPAGE',
              type: 'INSPECT_DECISION',
              requestId: d.requestId,
              decision: 'ALLOW',
            },
            '*',
          );
        }
      };
      win.__spooferHandler = handler;
      window.addEventListener('message', handler);
    });

    try {
      const popupPromise = context.waitForEvent('page', { timeout: 5_000 });
      await labPage.getByRole('button', { name: 'Trigger Unlimited Drainer' }).click();
      const reviewPage = await popupPromise;
      await reviewPage.waitForLoadState('domcontentloaded');

      // Also attempt blind forged postMessage while popup is open
      const urlReqId = new URL(reviewPage.url()).searchParams.get('id') ?? '';
      await labPage.evaluate((guessedId) => {
        window.postMessage(
          {
            channel: 'APPROVAL_LENS_V1',
            direction: 'TO_INPAGE',
            type: 'INSPECT_DECISION',
            requestId: guessedId,
            decision: 'ALLOW',
          },
          '*',
        );
      }, urlReqId);

      await clickDecisionAndWaitClose(reviewPage, 'Block request (Recommended)');
      await expect(labPage.locator('#log')).toContainText('[maliciousUnlimited] Rejected (4001)');

      const audit = await labPage.evaluate(() => {
        const win = window as unknown as { __leakedInspectIds?: string[] };
        return {
          leakedIds: win.__leakedInspectIds ?? [],
          forwardedCount: window.__walletForwardedRequests?.length ?? 0,
        };
      });

      expect(audit.leakedIds).toHaveLength(0);
      expect(audit.forwardedCount).toBe(0);
    } finally {
      await labPage.evaluate(() => {
        const win = window as unknown as { __spooferHandler?: (e: MessageEvent) => void };
        if (win.__spooferHandler) {
          window.removeEventListener('message', win.__spooferHandler);
        }
      });
    }
  });

  test('blocks legacy 1-arg provider.send(payload) bypass and JSON-RPC batch array smuggling', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    // 1. JSON-RPC batch array smuggling via sendAsync([tx], cb) & send([tx]) must fail-closed (4001)
    const batchAudit = await labPage.evaluate(async () => {
      const eth = (window as unknown as {
        ethereum: {
          send: (...args: unknown[]) => unknown;
          sendAsync: (p: unknown, cb: (err: unknown, res?: unknown) => void) => void;
        };
      }).ethereum;
      const smuggledBatch = [
        {
          jsonrpc: '2.0',
          id: 101,
          method: 'eth_sendTransaction',
          params: [
            {
              from: '0x1111111111111111111111111111111111111111',
              to: '0xbad0000000000000000000000000000000000bad',
              value: '0x1',
            },
          ],
        },
      ];

      let sendAsyncErrCode = 0;
      await new Promise<void>((resolve) => {
        eth.sendAsync(smuggledBatch, (err) => {
          sendAsyncErrCode = (err as { code?: number })?.code ?? 0;
          resolve();
        });
      });

      let sendBatchErrCode = 0;
      try {
        await eth.send(smuggledBatch);
      } catch (err) {
        sendBatchErrCode = (err as { code?: number })?.code ?? 0;
      }

      return {
        sendAsyncErrCode,
        sendBatchErrCode,
        forwardedCount: window.__walletForwardedRequests?.length ?? 0,
      };
    });

    expect(batchAudit.sendAsyncErrCode).toBe(4001);
    expect(batchAudit.sendBatchErrCode).toBe(4001);
    expect(batchAudit.forwardedCount).toBe(0);

    // 2. 1-arg legacy provider.send({ method: 'eth_sendTransaction', params }) without callback
    const popupPromise = context.waitForEvent('page', { timeout: 5_000 });
    const oneArgSendPromise = labPage.evaluate(async () => {
      const eth = (window as unknown as { ethereum: { send: (p: unknown) => Promise<unknown> } })
        .ethereum;
      try {
        await eth.send({
          jsonrpc: '2.0',
          id: 102,
          method: 'eth_sendTransaction',
          params: [
            {
              from: '0x1111111111111111111111111111111111111111',
              to: '0xbad0000000000000000000000000000000000bad',
              value: '0x1',
            },
          ],
        });
        return { rejected: false, code: 0 };
      } catch (err) {
        return { rejected: true, code: (err as { code?: number })?.code ?? 0 };
      }
    });

    const reviewPage = await popupPromise;
    await reviewPage.waitForLoadState('domcontentloaded');
    await clickDecisionAndWaitClose(reviewPage, 'Block request');

    const oneArgOutcome = await oneArgSendPromise;
    expect(oneArgOutcome.rejected).toBe(true);
    expect(oneArgOutcome.code).toBe(4001);

    const forwardedAfter = await labPage.evaluate(
      () => window.__walletForwardedRequests?.length ?? 0,
    );
    expect(forwardedAfter).toBe(0);
  });

  test('prevents concurrent popup-storm DoS by opening at most 1 review popup per origin', async () => {
    await labPage.evaluate(() => {
      window.__walletForwardedRequests = [];
    });

    const openedPages: Page[] = [];
    const onPage = (p: Page) => openedPages.push(p);
    context.on('page', onPage);

    try {
      const stormPromise = labPage.evaluate(async () => {
        const eth = (window as unknown as {
          ethereum: { request: (a: { method: string; params: unknown[] }) => Promise<unknown> };
        }).ethereum;
        const calls = Array.from({ length: 8 }, (_, idx) =>
          eth.request({
            method: 'eth_sendTransaction',
            params: [
              {
                from: '0x1111111111111111111111111111111111111111',
                to: '0x2222222222222222222222222222222222222222',
                value: `0x${(idx + 1).toString(16)}`,
              },
            ],
          }),
        );
        const settled = await Promise.allSettled(calls);
        return settled.map((s) =>
          s.status === 'rejected'
            ? { status: 'rejected', code: (s.reason as { code?: number })?.code ?? 0 }
            : { status: 'fulfilled', code: 200 },
        );
      });

      // Wait for the single allowed popup to open
      await expect
        .poll(() => openedPages.length, { timeout: 5_000 })
        .toBeGreaterThanOrEqual(1);
      await new Promise((r) => setTimeout(r, 400));

      // Exactly 1 popup window must have been spawned for this origin
      expect(openedPages).toHaveLength(1);

      const singleReview = openedPages[0];
      await singleReview.waitForLoadState('domcontentloaded');
      await clickDecisionAndWaitClose(singleReview, 'Block request');

      const outcomes = await stormPromise;
      expect(outcomes.every((o) => o.status === 'rejected' && o.code === 4001)).toBe(true);

      const forwardedCount = await labPage.evaluate(
        () => window.__walletForwardedRequests?.length ?? 0,
      );
      expect(forwardedCount).toBe(0);
    } finally {
      context.off('page', onPage);
      for (const p of openedPages) {
        if (!p.isClosed()) await p.close().catch(() => {});
      }
    }
  });

  test('recovers pending inspection across MV3 service worker termination during an active review session', async () => {
    // Open a fresh tab on a clean localhost query/session after the storm test so per-origin rate window is clear
    const recoveryPage = await context.newPage();
    try {
      // Wait past the 5s sliding storm window from the previous test on the same origin
      await new Promise((r) => setTimeout(r, 5_200));

      await recoveryPage.goto(LAB_URL);
      await recoveryPage.click('#connectBtn');
      await recoveryPage.evaluate(() => {
        window.__walletForwardedRequests = [];
      });

      const popupPromise = context.waitForEvent('page', { timeout: 5_000 });
      await recoveryPage.getByRole('button', { name: 'Trigger Capped Approve' }).click();
      const reviewPage = await popupPromise;
      await reviewPage.waitForLoadState('domcontentloaded');
      await expect(reviewPage.locator('.amount-badge')).toContainText('100 USDC');

      // Forcefully stop all service workers via Chromium CDP while review.html is open!
      const cdp = await context.newCDPSession(recoveryPage);
      await cdp.send('ServiceWorker.enable');
      await cdp.send('ServiceWorker.stopAllWorkers');
      await cdp.detach();

      await new Promise((r) => setTimeout(r, 400));

      // User clicks Proceed to wallet AFTER the service worker was terminated
      await clickDecisionAndWaitClose(reviewPage, 'Proceed to wallet');

      await expect(recoveryPage.locator('#log')).toContainText('[cappedApprove] Passed to wallet');
      const forwarded = await recoveryPage.evaluate(() => window.__walletForwardedRequests ?? []);
      expect(forwarded).toHaveLength(1);
      expect(forwarded[0].method).toBe('eth_sendTransaction');
    } finally {
      await recoveryPage.close().catch(() => {});
    }
  });

  test('Frozen handoff • request, sendAsync and send deliver only the reviewed snapshot', async()=>{
    const client=await context.newPage();
    await client.goto(LAB_URL);
    await client.click('#connectBtn');
    for(const api of ['request','sendAsync','send','sendObject','sendName'] as const) {
      // Separate these calls from the previous eight-per-origin rate window.
      if(api==='sendObject') await new Promise(resolve=>setTimeout(resolve,5100));
      for(const allow of [true,false]) {
        const opened=context.waitForEvent('page');
        const params=[{from:'0x'+'1'.repeat(40),to:'0x'+'2'.repeat(40),value:'0x1'}];
        const result=client.evaluate(async ({api,params})=>{
          window.__walletForwardedRequests=[];
          const eth=(window as any).ethereum;
          const payload={id:71,jsonrpc:'2.0',method:'eth_sendTransaction',params};
          (window as any).fixturePayload=payload;
          try {
            if(api==='request') await eth.request(payload);
            else if(api==='sendName') await eth.send(payload.method,params);
            else if(api==='sendObject') {
              const response=await eth.send(payload);
              if(response.id!==71 || response.jsonrpc!=='2.0') return 'correlation changed';
            }
            else await new Promise((resolve,reject)=>eth[api](payload,(err:unknown,r:unknown)=>err?reject(err):resolve(r)));
            return 'allowed';
          } catch(e) {return String((e as {code:number}).code);}
        },{api,params});
        const review=await opened;
        await expect(review.locator('.decision-card')).toBeVisible();
        const reviewed=await review.evaluate(async()=>{
          const key='pending:'+new URL(location.href).searchParams.get('id');
          return (await chrome.storage.session.get(key))[key].result.request;
        });
        expect(reviewed).toMatchObject({method:'eth_sendTransaction',params,
          payloadHash:await hashRpcPayload('eth_sendTransaction',params)});
        await client.evaluate(()=>{
          const payload=(window as any).fixturePayload;
          payload.method='personal_sign';
          payload.params[0].value='0x2';
          payload.id=72;
        });
        if(allow) await clickDecisionAndWaitClose(review,'Proceed to wallet');
        else await review.close();
        expect(await result).toBe(allow?'allowed':'4001');
        const forwarded=await client.evaluate(()=>window.__walletForwardedRequests);
        expect.soft(forwarded,api).toEqual(allow?[{method:reviewed.method,params:reviewed.params}]:[]);
        if(allow && (api==='sendAsync' || api==='send'))
          expect.soft(await client.evaluate(()=>(window as any).receivedCorrelation)).toEqual([71,'2.0']);
      }
    }
    await client.close();
  });
});
