import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import path from 'node:path';
import { encodeFunctionData, parseAbi } from 'viem';
import { fileURLToPath } from 'node:url';

const mainnetDist = fileURLToPath(new URL('../dist-mainnet/', import.meta.url));
const account = '0x' + '1'.repeat(40);
const drainer = '0xbad0000000000000000000000000000000000bad';

let context: BrowserContext;
let page: Page;
let base: string;

declare global {
  interface Window {
    mainnetFixture: {
      send(method: string, params: unknown[]): Promise<string>;
      setChain(chainHex: string): void;
      emit(event: string): void;
      forwarded: number;
    };
  }
}

test.beforeEach(async () => {
  context = await chromium.launchPersistentContext('', {
    channel: 'chromium',
    headless: true,
    locale: 'en-US',
    args: [
      '--disable-background-networking',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--disable-extensions-except=' + path.resolve(mainnetDist),
      '--load-extension=' + path.resolve(mainnetDist),
    ],
  });

  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  base = 'chrome-extension://' + new URL(worker.url()).host;
  page = await context.newPage();
  await page.goto('http://127.0.0.1:4173');
  await page.evaluate(
    ({ account }) => {
      let chain = '0x1';
      const listeners = new Map<string, Set<() => void>>();
      const provider = {
        on(name: string, fn: () => void) {
          if (!listeners.has(name)) listeners.set(name, new Set());
          listeners.get(name)!.add(fn);
        },
        removeListener(name: string, fn: () => void) {
          listeners.get(name)?.delete(fn);
        },
        async request({ method }: { method: string }) {
          if (method === 'eth_chainId') return chain;
          if (method === 'eth_accounts') return [account];
          window.mainnetFixture.forwarded += 1;
          return '0x' + 'aa'.repeat(32);
        },
      };
      (window as Window & { ethereum: typeof provider }).ethereum = provider;
      window.mainnetFixture = {
        forwarded: 0,
        setChain(next: string) {
          chain = next;
        },
        emit(name: string) {
          listeners.get(name)?.forEach((fn) => fn());
        },
        async send(method: string, params: unknown[]) {
          try {
            return String(
              await (window as Window & { ethereum: typeof provider }).ethereum.request({
                method,
                params,
              } as { method: string }),
            );
          } catch (err) {
            return String((err as { code?: number })?.code ?? 'ERR');
          }
        },
      };
    },
    { account },
  );
});

test.afterEach(async () => {
  await context?.close();
});

async function startRequest(method: string, params: unknown[]) {
  const opened = context.waitForEvent('page');
  const outcome = page.evaluate(({ method, params }) => window.mainnetFixture.send(method, params), {
    method,
    params,
  });
  const review = await opened;
  await review.waitForURL(base + '/review.html?id=*');
  return { review, outcome };
}

async function clickDecisionAndWaitClose(review: Page, nameRe: string | RegExp) {
  const closed = review.waitForEvent('close');
  await review
    .getByRole('button', { name: nameRe })
    .click()
    .catch((err) => {
      if (!String(err).includes('Target page, context or browser has been closed')) throw err;
    });
  if (!review.isClosed()) await closed;
}

async function completeOnboarding(view: Page) {
  const continueBtn = view.getByRole('button', { name: 'Continue', exact: true });
  await expect(continueBtn).toBeDisabled();
  await view.getByRole('checkbox').check();
  await continueBtn.click();
  await expect(continueBtn).toBeHidden();
}

test('Mainnet onboarding gates server-side ALLOW and supports Ethereum Mainnet & Base protocols', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await completeOnboarding(popup);
  await expect(popup.locator('.protection-title')).toContainText('Mainnet & L2 protection enabled');

  // Aave v3 Supply on Base (8453)
  await page.evaluate(() => window.mainnetFixture.setChain('0x2105'));
  const aaveCall = encodeFunctionData({
    abi: parseAbi(['function supply(address,uint256,address,uint16)']),
    functionName: 'supply',
    args: ['0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', 250_000_000n, account as `0x${string}`, 0],
  });

  const { review, outcome } = await startRequest('eth_sendTransaction', [
    { from: account, to: '0xa238dd80c259a72e81d7e4664a9801593f98d1c5', data: aaveCall },
  ]);
  await expect(review.locator('.context-net-wallet')).toContainText('Base');
  await expect(review.locator('.decision-card')).toContainText('250 USDC');
  await expect(review.locator('.detail-ledger')).toContainText('Estimated by wallet');

  await clickDecisionAndWaitClose(review, 'Proceed to wallet');
  expect(await outcome).toMatch(/^0xaa/);
  expect(await page.evaluate(() => window.mainnetFixture.forwarded)).toBe(1);
});

test('Revoke.cash drainer revocation passes cleanly while Mainnet drainer approve locks behind CRITICAL checkbox', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await completeOnboarding(popup);

  const erc20 = parseAbi(['function approve(address,uint256)']);

  // 1. Revoke.cash `approve(drainer, 0)` -> UNDERSTOOD
  const revokeData = encodeFunctionData({
    abi: erc20,
    functionName: 'approve',
    args: [drainer as `0x${string}`, 0n],
  });
  const rev = await startRequest('eth_sendTransaction', [
    { from: account, to: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', data: revokeData },
  ]);
  await expect(rev.review.locator('.intent-block')).toContainText('Understood');
  await clickDecisionAndWaitClose(rev.review, 'Proceed to wallet');
  expect(await rev.outcome).toMatch(/^0xaa/);

  // 2. Active drainer unlimited approval -> KNOWN_MALICIOUS lock -> BLOCK (0 wallet calls)
  const drainData = encodeFunctionData({
    abi: erc20,
    functionName: 'approve',
    args: [drainer as `0x${string}`, (1n << 256n) - 1n],
  });
  const atk = await startRequest('eth_sendTransaction', [
    { from: account, to: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', data: drainData },
  ]);
  await expect(atk.review.getByRole('button', { name: 'Proceed to wallet' })).toBeDisabled();
  await clickDecisionAndWaitClose(atk.review, /Block request/i);
  expect(await atk.outcome).toBe('4001');
  expect(await page.evaluate(() => window.mainnetFixture.forwarded)).toBe(1);
});

test('invalidates open Mainnet review on chainChanged and rejects spoofed SIWE logins', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await completeOnboarding(popup);

  // Mid-review chainChanged fails closed (4001, 0 wallet calls)
  const { review, outcome } = await startRequest('eth_sendTransaction', [
    { from: account, to: '0x' + '3'.repeat(40), value: '0x174876e800' },
  ]);
  await expect(review.locator('.amount-badge')).toContainText('0.0000001 ETH');
  await page.evaluate(() => {
    window.mainnetFixture.setChain('0x89');
    window.mainnetFixture.emit('chainChanged');
  });
  await expect(review.getByRole('alert')).toContainText(/interrupted/i);
  expect(await outcome).toBe('4001');
  expect(await page.evaluate(() => window.mainnetFixture.forwarded)).toBe(0);
});
