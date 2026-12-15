import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const beta = fileURLToPath(new URL('../dist-beta/', import.meta.url));
const account = '0x' + '1'.repeat(40);
const sepolia = '0xaa36a7';
let context: BrowserContext;
let page: Page;
let base: string;

declare global {
  interface Window {
    fixture: {
      submit(): Promise<string>;
      change(name: string, silent?: boolean): void;
      forwarded: number;
    };
  }
}

test.beforeEach(async () => {
  context = await chromium.launchPersistentContext('', {
    channel: 'chromium', headless: true, locale: 'en-US',
    args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--disable-extensions-except=' + path.resolve(beta), '--load-extension=' + path.resolve(beta)],
  });
  const worker = context.serviceWorkers()[0] ?? await context.waitForEvent('serviceworker');
  base = 'chrome-extension://' + new URL(worker.url()).host;
  page = await context.newPage();
  await page.goto('http://127.0.0.1:4173');
  await page.evaluate(({ account, sepolia }) => {
    let chain = sepolia;
    let current = account;
    const listeners = new Map<string, Set<() => void>>();
    const provider = {
      on(name: string, fn: () => void) {
        if (!listeners.has(name)) listeners.set(name, new Set());
        listeners.get(name)!.add(fn);
      },
      removeListener(name: string, fn: () => void) { listeners.get(name)?.delete(fn); },
      async request({ method }: { method: string; params?: unknown[] }) {
        if (method === 'eth_chainId') return chain;
        if (method === 'eth_accounts') return [current];
        window.fixture.forwarded++;
        return 'sent';
      },
    };
    const win = window as Window & { ethereum: typeof provider };
    win.ethereum = provider;
    window.fixture = {
      forwarded: 0,
      change(name, silent) {
        if (name === 'chainChanged') chain = chain === sepolia ? '0x1' : sepolia;
        if (name === 'accountsChanged') current = '0x' + '2'.repeat(40);
        if (!silent) listeners.get(name)?.forEach(fn => fn());
      },
      async submit() {
        try {
          return String(await win.ethereum.request({ method: 'eth_sendTransaction',
            params: [{ from: current, to: '0x' + '3'.repeat(40), value: '0x1' }] }));
        } catch (error) { return String((error as { code: number }).code); }
      },
    };
  }, { account, sepolia });
});

test.afterEach(async () => { await context?.close(); });

async function start() {
  const opened = context.waitForEvent('page');
  const outcome = page.evaluate(() => window.fixture.submit());
  const review = await opened;
  await review.waitForURL(base + '/review.html?id=*');
  return { review, outcome };
}

async function acknowledge(view: Page) {
  const accept = view.getByRole('button', { name: 'Continue', exact: true });
  await expect(accept).toBeDisabled();
  await view.getByRole('checkbox', { name: /disposable Sepolia/i }).check();
  await accept.click();
  await expect(accept).toBeHidden();
}

test('review-first onboarding persists, popup cannot decide, supported request proceeds once', async () => {
  const { review, outcome } = await start();
  await expect(review.getByText(/disposable Sepolia/i).first()).toBeVisible();
  const requestId = new URL(review.url()).searchParams.get('id')!;
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  const response = await popup.evaluate(id => chrome.runtime.sendMessage({
    type: 'SUBMIT_DECISION', requestId: id, decision: 'ALLOW',
  }), requestId);
  expect(response.ok).toBe(false);
  expect(await review.evaluate(id => chrome.runtime.sendMessage({
    type: 'SUBMIT_DECISION', requestId: id, decision: 'ALLOW',
  }), requestId)).toMatchObject({ ok: false });
  await acknowledge(review);
  await popup.reload();
  await expect(popup.locator('.protection-title')).toContainText('Sepolia');
  await review.getByRole('button', { name: 'Proceed to wallet' }).click();
  expect(await outcome).toBe('sent');
  expect(await page.evaluate(() => window.fixture.forwarded)).toBe(1);
});

test('popup-first onboarding and unsupported network cannot proceed', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await acknowledge(popup);
  await page.evaluate(() => window.fixture.change('chainChanged'));
  const { review, outcome } = await start();
  await expect(review.getByRole('alert')).toContainText(/Sepolia/);
  await expect(review.getByRole('button', { name: 'Proceed to wallet' })).toHaveCount(0);
  await review.getByRole('button', { name: /Block request/ }).click();
  expect(await outcome).toBe('4001');
  expect(await page.evaluate(() => window.fixture.forwarded)).toBe(0);
});

for (const event of ['accountsChanged', 'chainChanged', 'disconnect']) {
  test('invalidates open review on ' + event, async () => {
    const { review, outcome } = await start();
    await acknowledge(review);
    await page.evaluate(name => window.fixture.change(name), event);
    await expect(review.getByRole('alert')).toContainText(/interrupted/i);
    expect(await outcome).toBe('4001');
    expect(await page.evaluate(() => window.fixture.forwarded)).toBe(0);
  });
}

test('rechecks a silently changed account before wallet handoff', async () => {
  const { review, outcome } = await start();
  await acknowledge(review);
  await page.evaluate(() => window.fixture.change('accountsChanged', true));
  await review.getByRole('button', { name: 'Proceed to wallet' }).click();
  expect(await outcome).toBe('4001');
  expect(await page.evaluate(() => window.fixture.forwarded)).toBe(0);
});
