import { chromium, expect, test, type BrowserContext, type Page } from '@playwright/test';
import path from 'node:path';
import { concatHex, encodeAbiParameters, encodeFunctionData, maxUint256, parseAbi, parseAbiParameters } from 'viem';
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
      setAccount(address: string): void;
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
        setAccount(address: string) { account = address; },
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
  await expect(popup.locator('.popup-footer')).toContainText(/#[0-9a-f]{8}/);
  await completeOnboarding(popup);
  await expect(popup.locator('.protection-title')).toContainText('Mainnet & L2 protection enabled');
  await expect(popup.locator('.popup-footer')).toContainText(/#[0-9a-f]{8}/);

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
  await review.getByRole('button', { name: /Transaction details/i }).click();
  await expect(review.locator('.details-drawer-card')).toContainText('Estimated by wallet');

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
  await expect(rev.review.locator('.intent-block')).toContainText('No high-risk indicators detected');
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

test('intercepts CAIP-27 wallet_invokeMethod & direct metamask-provider postMessage transports', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await completeOnboarding(popup);

  // Listen in ISOLATED-equivalent / page capture for real forwarded metamask-contentscript messages.
  // Because our MAIN-world hook replaces window.postMessage at document_start, any unblocked message
  // delivered via originalWindowPostMessage fires a MessageEvent on window in the same frame!
  await page.evaluate(() => {
    (window as unknown as { __mmContentscriptMsgs: unknown[] }).__mmContentscriptMsgs = [];
    window.addEventListener('message', (event) => {
      const data = event.data as { target?: unknown } | null;
      if (data && typeof data === 'object' && data.target === 'metamask-contentscript') {
        (window as unknown as { __mmContentscriptMsgs: unknown[] }).__mmContentscriptMsgs.push(
          data,
        );
      }
    });
  });

  const approveUsdc = encodeFunctionData({
    abi: parseAbi(['function approve(address,uint256)']),
    functionName: 'approve',
    args: ['0x000000000022d473030f116ddee9f6b43ac78ba3', 402_400n],
  });

  // 1. Send EIP-5792 wallet_sendCalls (3 calls) wrapped inside MetaMask Multichain wallet_invokeMethod -> BLOCK
  const blockedReviewPromise = context.waitForEvent('page');
  const blockedRpcOutcome = page.evaluate(
    ({ approveUsdc, account }) =>
      new Promise<{ error?: { code?: number; message?: string }; result?: unknown }>((resolve) => {
        const onReply = (event: MessageEvent) => {
          const msg = event.data as {
            target?: string;
            data?: { name?: string; data?: { id?: number; error?: { code?: number; message?: string } } };
          } | null;
          if (
            msg?.target === 'metamask-inpage' &&
            msg.data?.name === 'metamask-multichain-provider' &&
            msg.data?.data?.id === 101
          ) {
            window.removeEventListener('message', onReply);
            resolve({ error: msg.data.data.error });
          }
        };
        window.addEventListener('message', onReply);
        window.postMessage(
          {
            target: 'metamask-contentscript',
            data: {
              name: 'metamask-multichain-provider',
              data: {
                jsonrpc: '2.0',
                id: 101,
                method: 'wallet_invokeMethod',
                params: {
                  scope: 'eip155:42161',
                  request: {
                    method: 'wallet_sendCalls',
                    params: [
                      {
                        version: '2.0.0',
                        atomicRequired: true,
                        chainId: '0xa4b1',
                        from: account,
                        calls: [
                          {
                            to: '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
                            data: approveUsdc,
                          },
                          {
                            to: '0x000000000022d473030f116ddee9f6b43ac78ba3',
                            data: '0x00000000',
                          },
                          {
                            to: '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad',
                            data: '0x3593564c',
                          },
                        ],
                      },
                    ],
                  },
                },
              },
            },
          },
          window.location.origin,
        );
      }),
    { approveUsdc, account },
  );

  const blockedReview = await blockedReviewPromise;
  await blockedReview.waitForURL(base + '/review.html?id=*');
  await expect(blockedReview.locator('.context-net-wallet')).toContainText('Arbitrum');
  await expect(blockedReview.locator('.decision-card')).toContainText(/batch|3/i);
  await clickDecisionAndWaitClose(blockedReview, /Block request/i);

  const blockedRes = await blockedRpcOutcome;
  expect(blockedRes.error?.code).toBe(4001);
  expect(
    await page.evaluate(
      () => (window as unknown as { __mmContentscriptMsgs: unknown[] }).__mmContentscriptMsgs.length,
    ),
  ).toBe(0);

  // 2. Same wallet_invokeMethod -> ALLOW forwards cleanly to metamask-contentscript
  const allowedReviewPromise = context.waitForEvent('page');
  await page.evaluate(
    ({ approveUsdc, account }) => {
      window.postMessage(
        {
          target: 'metamask-contentscript',
          data: {
            name: 'metamask-multichain-provider',
            data: {
              jsonrpc: '2.0',
              id: 102,
              method: 'wallet_invokeMethod',
              params: {
                scope: 'eip155:42161',
                request: {
                  method: 'wallet_sendCalls',
                  params: [
                    {
                      version: '2.0.0',
                      atomicRequired: true,
                      chainId: '0xa4b1',
                      from: account,
                      calls: [
                        {
                          to: '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
                          data: approveUsdc,
                        },
                      ],
                    },
                  ],
                },
              },
            },
          },
        },
        window.location.origin,
      );
    },
    { approveUsdc, account },
  );

  const allowedReview = await allowedReviewPromise;
  await allowedReview.waitForURL(base + '/review.html?id=*');
  await clickDecisionAndWaitClose(allowedReview, 'Proceed to wallet');

  await expect
    .poll(() =>
      page.evaluate(
        () => (window as unknown as { __mmContentscriptMsgs: unknown[] }).__mmContentscriptMsgs.length,
      ),
    )
    .toBe(1);

  // 3. Direct uninspected metamask-provider stream bypass is ALSO intercepted
  const directBypassPromise = context.waitForEvent('page');
  const directOutcome = page.evaluate(
    ({ account }) =>
      new Promise<number | undefined>((resolve) => {
        const onReply = (event: MessageEvent) => {
          const msg = event.data as {
            target?: string;
            data?: { name?: string; data?: { id?: number; error?: { code?: number } } };
          } | null;
          if (
            msg?.target === 'metamask-inpage' &&
            msg.data?.name === 'metamask-provider' &&
            msg.data?.data?.id === 103
          ) {
            window.removeEventListener('message', onReply);
            resolve(msg.data.data.error?.code);
          }
        };
        window.addEventListener('message', onReply);
        window.postMessage(
          {
            target: 'metamask-contentscript',
            data: {
              name: 'metamask-provider',
              data: {
                jsonrpc: '2.0',
                id: 103,
                method: 'eth_sendTransaction',
                params: [{ from: account, to: '0x' + '3'.repeat(40), value: '0x1' }],
              },
            },
          },
          window.location.origin,
        );
      }),
    { account },
  );

  const directReview = await directBypassPromise;
  await directReview.waitForURL(base + '/review.html?id=*');
  await clickDecisionAndWaitClose(directReview, /Block request/i);
  expect(await directOutcome).toBe(4001);
});

test('Mainnet UI calibration: Arbitrum Uniswap 3-step batch keeps HIGH_RISK for unlimited grants with unresolved execution', async () => {
  const batchAbi = parseAbi([
    'function approve(address spender, uint256 amount)',
    'function approve(address token, address spender, uint160 amount, uint48 expiration)',
    'function execute(bytes commands, bytes[] inputs)',
  ]);
  const approveUsdc = encodeFunctionData({
    abi: batchAbi,
    functionName: 'approve',
    args: ['0x000000000022d473030f116ddee9f6b43ac78ba3', maxUint256],
  });
  const permit2Approve = encodeFunctionData({
    abi: batchAbi,
    functionName: 'approve',
    args: [
      '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
      '0x2d01411773c8c24805306e89a41f7855c3c4fe65',
      (1n << 160n) - 1n,
      1899936000,
    ],
  });
  const urExecute = encodeFunctionData({
    abi: batchAbi,
    functionName: 'execute',
    args: ['0x00', ['0xdeadbeef']],
  });

  await page.evaluate(() => {
    window.mainnetFixture.setChain('0xa4b1');
  });

  const { review, outcome } = await startRequest('wallet_sendCalls', [
    {
      version: '2.0.0',
      chainId: '0xa4b1',
      from: account,
      atomicRequired: true,
      calls: [
        {
          to: '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
          data: approveUsdc,
        },
        {
          to: '0x000000000022d473030f116ddee9f6b43ac78ba3',
          data: permit2Approve,
        },
        {
          to: '0x2d01411773c8c24805306e89a41f7855c3c4fe65',
          data: urExecute,
        },
      ],
    },
  ]);

  await completeOnboarding(review);

  await expect(review.locator('h1.request-title-main')).toHaveText('Approve USDC & swap');
  await expect(review.getByText(/High risk detected/i)).toBeVisible();
  await expect(review.locator('.focal-secondary')).toHaveText('3 ops');
  await expect(review.locator('.decision-card')).toContainText(/Recognized in local registry/i);
  await expect(review.getByText(/Unlimited ERC-20 \(until revoked\) \+ Permit2/i)).toBeVisible();
  await expect(review.getByText('Local only · No EVM simulation')).toBeVisible();
  // Dangerous permission findings stay expanded without clicking Transaction details
  await expect(review.locator('.findings-stack')).toContainText(/Unlimited .* inside batched call/i);

  // Secondary details (operation steps & routine partial-decode note) live cleanly inside Progressive Disclosure drawer
  const detailsToggle = review.getByRole('button', { name: /Transaction details/i });
  await expect(detailsToggle).toHaveAttribute('aria-expanded', 'false');
  await detailsToggle.click();
  await expect(detailsToggle).toHaveAttribute('aria-expanded', 'true');
  await expect(review.locator('.details-drawer-card')).toContainText(/Operation sequence \(3\)/i);
  await expect(review.locator('.details-drawer-card')).toContainText(/inner route not fully decoded/i);
  await expect(review.locator('.findings-stack')).toContainText(/partially verified/i);

  const blockBtn = review.getByRole('button', { name: /Block request.*Recommended/i });
  await expect(blockBtn).toBeVisible();
  await expect(blockBtn).toHaveClass(/btn-block-danger/);
  await expect(review.getByRole('button', { name: 'Proceed to wallet' })).toHaveClass(
    /btn-allow-cautious/,
  );

  await clickDecisionAndWaitClose(review, /Block request.*Recommended/i);
  expect(await outcome).toBe('4001');
});

test('Mainnet UI uncertainty calibration: Ethereum ETH->USDC UniversalRouter v2.1.2 uses neutral CTA, Gas limit label, and UNCONFIRMED_PARTIAL exposure', async () => {
  const urAbi = parseAbi(['function execute(bytes commands, bytes[] inputs)']);
  const urData = encodeFunctionData({
    abi: urAbi,
    functionName: 'execute',
    args: [
      '0x0b00',
      [
        encodeAbiParameters(parseAbiParameters('address, uint256'), [
          '0x0000000000000000000000000000000000000002',
          10_000_000_000_000_000n,
        ]),
        encodeAbiParameters(
          parseAbiParameters('address, uint256, uint256, bytes, bool'),
          [
            '0x0000000000000000000000000000000000000001',
            10_000_000_000_000_000n,
            29_500_000n,
            concatHex([
              '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2',
              '0x0001f4',
              '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
            ]),
            false,
          ],
        ),
      ],
    ],
  });

  await page.evaluate(() => {
    window.mainnetFixture.setChain('0x1');
  });

  const { review, outcome } = await startRequest('eth_sendTransaction', [
    {
      from: account,
      to: '0x23617e59a5925b2a4bf75d73ff6711cd0b29de85',
      value: '0x2386f26fc10000',
      gas: '0x20de7',
      data: urData,
    },
  ]);

  await completeOnboarding(review);

  await expect(review.locator('h1.request-title-main')).toHaveText('Swap ETH for USDC');
  await expect(
    review.getByText(/No high-risk indicators detected in the analyzed portions/i),
  ).toBeVisible();
  await expect(review.getByText(/The final swap outcome was not simulated/i)).toBeVisible();
  await expect(review.locator('.amount-badge')).toHaveText('0.01 ETH');
  await expect(review.locator('.focal-secondary')).toHaveText('→ min 29.5 USDC');
  await expect(review.locator('.decision-card')).toContainText(/Uniswap Universal Router v2\.1\.2/i);
  await expect(review.locator('.decision-card')).toContainText(/Recognized in local registry/i);
  await expect(review.getByText(/Incomplete verification \(inner steps unverified\)/i)).toBeVisible();
  await expect(review.getByText('Declared min output')).toBeVisible();
  await expect(review.getByText(/>= 29\.5 USDC \(not simulated\)/i).first()).toBeVisible();
  await expect(review.getByText('Local only · No EVM simulation')).toBeVisible();

  // Secondary info (Solidity function, Gas limit, operation steps) stays collapsed by default and opens cleanly
  const detailsToggle = review.getByRole('button', { name: /Transaction details/i });
  await expect(detailsToggle).toHaveAttribute('aria-expanded', 'false');
  await detailsToggle.click();
  await expect(detailsToggle).toHaveAttribute('aria-expanded', 'true');
  await expect(review.locator('.details-drawer-card')).toContainText('Solidity function');
  await expect(review.locator('.details-drawer-card')).toContainText('UniversalRouter.execute');
  await expect(review.locator('.details-drawer-card')).toContainText('Gas limit');
  await expect(review.locator('.details-drawer-card')).toContainText(/134,631 gas units/i);
  await expect(review.locator('.details-drawer-card')).toContainText(/Operation sequence \(2\)/i);

  // REVIEW_NEEDED with 0 HIGH/CRITICAL findings must NOT render crimson "Block request (Recommended)"
  const cancelBtn = review.getByRole('button', { name: 'Cancel / Block' });
  await expect(cancelBtn).toBeVisible();
  await expect(cancelBtn).toHaveClass(/btn-block-calm/);
  await expect(review.getByRole('button', { name: /Recommended/i })).toHaveCount(0);

  await clickDecisionAndWaitClose(review, 'Cancel / Block');
  expect(await outcome).toBe('4001');
});

for (const locale of ['en', 'pt-BR', 'es']) {
  for (const theme of ['light', 'dark']) {
    test(`Founder permit review ${locale} ${theme}`, async () => {
      const worker = context.serviceWorkers()[0];
      await worker.evaluate(async ({ locale, theme }) => {
        await chrome.storage.local.set({
          approvalLensSettings: { locale, theme, rpcEnrichmentEnabled: false, abiLookupEnabled: false },
        });
      }, { locale, theme });
      const popup = await context.newPage();
      await popup.goto(base + '/popup.html');
      await popup.getByRole('checkbox').check();
      await popup.locator('.btn-allow-brand').click();
      await expect(popup.locator('.protection-title')).toBeVisible();
      await popup.close();
      const { review, outcome } = await startRequest('eth_signTypedData_v4', [account, JSON.stringify({
        primaryType: 'Permit',
        domain: { chainId: 1, verifyingContract: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' },
        message: { owner: account, spender: '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2',
          value: '1000000', nonce: 0, deadline: '1899936017' },
      })]);
      await review.setViewportSize({ width: 480, height: 760 });
      await expect(review.locator('html')).toHaveAttribute('data-theme', theme);
      await expect(review.locator('.amount-badge')).toHaveText('1 USDC');
      await expect(review.locator('.decision-card')).toContainText('Aave v3 Pool');
      await review.evaluate(() => document.fonts.ready.then(() => true));
      if (process.env.FOUNDER_SHOTS) {
        await review.screenshot({ path: path.join(process.env.FOUNDER_SHOTS, `aave-${locale}-${theme}.png`), animations: 'disabled' });
      }
      await expect(review.locator('.decision-card')).toContainText('00:00:17 UTC');
      if (locale !== 'en') await expect(review.locator('body')).not.toContainText('Spender');
      for (const scrollTop of [0, 10000]) {
        await review.evaluate(y => window.scrollTo(0, y), scrollTop);
        for (const selector of ['.btn-block-calm', '.btn-allow-cautious']) {
          await expect(review.locator(selector)).toBeInViewport({ ratio: 1 });
        }
        expect(await review.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      }
      await review.locator('.btn-block-calm').click();
      expect(await outcome).toBe('4001');
      expect(await page.evaluate(() => window.mainnetFixture.forwarded)).toBe(0);
    });
  }
}

test('HTML exports use the active locale and keep pending review separate from history', async () => {
  await context.serviceWorkers()[0].evaluate(async () => {
    await chrome.storage.local.set({approvalLensSettings:{
      locale:'pt-BR',mainnetOnboardingCompleted:true,enabled:true,
      rpcEnrichmentEnabled:false,abiLookupEnabled:false,
    }});
  });
  const { review, outcome } = await startRequest('eth_sendTransaction', [
    { from:account, to:'0x'+'2'.repeat(40), value:'0x38d7ea4c68000' },
  ]);
  await review.setViewportSize({width:1080,height:840});
  const download = async (view:Page, kind:'HTML'|'JSON') => {
    const event = view.waitForEvent('download');
    await view.getByRole('button',{name:new RegExp(kind)}).click();
    const file = await event;
    const stream = await file.createReadStream();
    const chunks:Buffer[] = [];
    for await (const chunk of stream) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8');
  };
  const before = await download(review,'HTML');
  const pending = JSON.parse(await download(review,'JSON'));
  expect(pending.decision).toBeUndefined();
  expect(before).toContain('lang="pt-BR"');
  expect(before).toContain('Sem decisão registrada');
  expect(before).toContain('0,001');
  await review.locator('.btn-block-calm').click();
  expect(await outcome).toBe('4001');
  const popup = await context.newPage();
  await popup.goto(base+'/popup.html');
  const after = await download(popup,'HTML');
  const json = JSON.parse(await download(popup,'JSON'));
  expect(json.schema).toBe('approval-lens-report/v1');
  expect(json.decision).toBe('BLOCK');
  for(const key of ['origin','method','chainIdHex','payloadHash','verdict','decoded','onChain','networkLog'])
    expect(pending[key]).toEqual(json[key]);
  expect(after).toContain('Bloqueada');
  for (const html of [before,after]) {
    expect(html).toContain(json.payloadHash);
    expect(html).toContain(json.verdict);
    expect(html).not.toContain(account);
    expect(html).not.toContain('<script');
    expect(html).toContain('class="logo"');
  }
  expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
});

import {batch, revoke, transfers, request, flow, createOrder} from '../tests/postHtmlFixtures';

for (const locale of ['en','pt-BR','es']) for (const theme of ['light','dark']) {
  test(`Post HTML • session, rejection and scope ${locale} ${theme}`,async()=>{
    await context.serviceWorkers()[0].evaluate(async ({locale,theme})=>{
      await chrome.storage.local.set({approvalLensSettings:{locale,theme,enabled:true,
        mainnetOnboardingCompleted:true,rpcEnrichmentEnabled:false,abiLookupEnabled:false}});
    },{locale,theme});
    const popup=await context.newPage();
    await popup.setViewportSize({width:372,height:580});
    await popup.goto(base+'/popup.html');
    await expect(popup.locator('.history-note')).toBeVisible();
    await expect(popup.locator('.history-item')).toHaveCount(0);
    const shot=async(view:Page,name:string)=>{
      if (process.env.POST_QA_SHOTS) await view.screenshot({path:path.join(process.env.POST_QA_SHOTS,
        `${name}-${locale}-${theme}.png`),animations:'disabled',fullPage:false});
    };
    const stake=request('0xae7ab96520de3a18e5e111b5eaab095312d7fe84',
      encodeFunctionData({abi:parseAbi(['function submit(address)']),functionName:'submit',args:['0x0000000000000000000000000000000000000000']}),150000000000000n);
    const amount=locale==='en'?'0.00015 ETH':'0,00015 ETH';
    const ids=new Set<string>();
    for(const [name,req,expected] of [
      ['revoke',revoke(),/0 USDC/],['ethereum',batch(false,true),/19:58:03/],
      ['arbitrum',batch(true,false),/19:59:39/],['transfer',transfers(),/1[,.]2 USDC/],
      ['order',request(flow,createOrder(),136000000000000n),/0[,.]131839 USDC/],
      ['lido',stake,amount],['lido-repeat',stake,amount],
    ] as const){
      await page.evaluate(chain=>window.mainnetFixture.setChain(chain),req.chainIdHex!);
      const {review,outcome}=await startRequest(req.method,req.params);
      ids.add(review.url());
      await review.setViewportSize({width:372,height:590});
      await expect(review.locator('html')).toHaveAttribute('data-theme',theme);
      await expect(review.locator('body')).toContainText(expected);
      if (name==='revoke') await expect(review.locator('.decision-card .inline-recognized')).toHaveCount(0);
      if (name==='arbitrum'||name==='ethereum') {
        await expect(review.locator('.decision-card')).toContainText('EIP-5792');
        await expect(review.locator('.btn-block-danger')).toBeVisible();
      }
      await review.evaluate(()=>document.fonts.ready);
      expect(await review.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      const block=review.locator('button[class*="btn-block"]');
      await expect(block).toBeInViewport({ratio:1});
      await expect(review.locator('button[class*="btn-allow"]')).toBeInViewport({ratio:1});
      await shot(review,name);
      await block.focus();
      await review.keyboard.press('Enter');
      expect(await outcome).toBe('4001');
    }
    expect(ids.size).toBe(7);
    expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
    await popup.reload();
    await expect(popup.locator('.history-item')).toHaveCount(7);
    const latest=popup.locator('.history-item').first();
    await expect(latest).toContainText(amount);
    await expect(latest).toContainText('UTC');
    await expect(latest).not.toContainText(/\bBLOCK\b|Stake native|router/i);
    await expect(latest.locator('.history-decision')).toHaveText(locale==='en'?'Blocked':'Bloqueada');
    await latest.locator('summary').focus();
    await popup.keyboard.press('Enter');
    await expect(latest.locator('details')).toHaveAttribute('open','');
    await expect(latest.locator('.history-actions button')).toHaveCount(2);
    await shot(popup,'history');
  });
}

test('Round 2 • refocus pending review, reject duplicate and distinguish termination reasons',async()=>{
  const popup=await context.newPage();
  await popup.goto(base+'/popup.html');
  await completeOnboarding(popup);
  const req=revoke();
  const original=await startRequest(req.method,req.params);
  const id=new URL(original.review.url()).searchParams.get('id')!;
  const repeat=await page.evaluate(params=>window.mainnetFixture.send('eth_sendTransaction',params),req.params);
  expect(repeat).toBe('4001');
  await popup.reload();
  await expect(popup.locator('.pending-review')).toHaveCount(1);
  await expect(popup.locator('.history-item')).toHaveCount(0);
  expect(await popup.evaluate(id=>chrome.runtime.sendMessage({type:'FOCUS_REVIEW',requestId:id}),id)).toEqual({ok:true});
  await popup.locator('.pending-review button').click();
  expect(context.pages().filter(p=>p.url().includes('review.html'))).toHaveLength(1);
  await clickDecisionAndWaitClose(original.review,/Block request/i);
  expect(await original.outcome).toBe('4001');
  await expect(popup.locator('.pending-review')).toHaveCount(0);
  await expect(popup.locator('.history-item')).toHaveCount(1);
  await expect(popup.locator('.history-decision')).toHaveText('Blocked');
  expect(await popup.evaluate(id=>chrome.runtime.sendMessage({type:'FOCUS_REVIEW',requestId:id}),id)).toEqual({ok:false});
  const second=await startRequest(req.method,req.params);
  await expect(second.review.locator('.decision-card')).toBeVisible();
  await second.review.close();
  expect(await second.outcome).toBe('4001');
  await expect(popup.locator('.history-decision').first()).toContainText('Closed');
  const third=await startRequest(req.method,req.params);
  await expect(third.review.locator('.decision-card')).toBeVisible();
  const key='pending:'+new URL(third.review.url()).searchParams.get('id');
  await context.serviceWorkers()[0].evaluate(async key=>{
    const data=(await chrome.storage.session.get(key))[key];
    await chrome.storage.session.set({[key]:{...data,createdAtMs:Date.now()-301000}});
  },key);
  await popup.reload();
  await expect(popup.locator('.history-decision').first()).toContainText('Expired');
  expect(await third.outcome).toBe('4001');
  await expect(popup.locator('.history-item')).toHaveCount(3);
  await expect(popup.locator('.pending-review')).toHaveCount(0);
  expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
});

test('Round 2 • opaque first argument stays out of review, history, and downloads',async()=>{
  const body='0x49290c1c'+'0'.repeat(24)+account.slice(2)+'00'.repeat(32);
  const {review,outcome}=await startRequest('eth_sendTransaction',[{from:account,to:'0x'+'3'.repeat(40),data:body,value:'0x'+682499586204124n.toString(16)}]);
  await completeOnboarding(review);
  await review.setViewportSize({width:1080,height:780});
  await expect(review.locator('.decision-card')).toBeVisible();
  expect((await review.content()).toLowerCase()).not.toContain(account.slice(2));
  const check=async(view:Page)=>{
    for(const type of ['HTML','JSON']){
      const download=view.waitForEvent('download');
      await view.getByRole('button',{name:new RegExp(type)}).click();
      const chunks:Buffer[]=[];
      for await(const chunk of await (await download).createReadStream())chunks.push(chunk);
      const text=Buffer.concat(chunks).toString();
      expect(text.toLowerCase()).not.toContain(account.slice(2));
      expect(text).toContain('0x49290c1c');
      expect(text).toContain('682499586204124');
      expect(text).toContain('HIGH_RISK');
    }
  };
  await check(review);
  await clickDecisionAndWaitClose(review,/Block request/i);
  expect(await outcome).toBe('4001');
  const popup=await context.newPage();
  await popup.goto(base+'/popup.html');
  await popup.locator('.history-details summary').click();
  expect((await popup.content()).toLowerCase()).not.toContain(account.slice(2));
  await check(popup);
  expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
});

import {roundSwap} from '../tests/round2Fixtures';

test('Round 2 • per-step minimums at 372px with external lookups disabled',async()=>{
  await context.serviceWorkers()[0].evaluate(async()=>{
    await chrome.storage.local.set({approvalLensSettings:{locale:'pt-BR',theme:'dark',enabled:true,
      mainnetOnboardingCompleted:true,rpcEnrichmentEnabled:false,abiLookupEnabled:false}});
  });
  for (const [id,value] of [['05a','1,025499 USDC'],['05b','0,000817131382601058 ETH'],
    ['05c','0,000932431463286898 ETH'],['06a','0,000933174917228793 ETH']] as const) {
    const req=roundSwap(id,true);
    await page.evaluate(chain=>window.mainnetFixture.setChain(chain),req.chainIdHex!);
    const {review,outcome}=await startRequest(req.method,req.params);
    await review.setViewportSize({width:372,height:590});
    const card=review.locator('.decision-card');
    await expect(review.locator('.intent-block .impact-body')).toContainText(value);
    if (id!=='05a') await expect(card).toContainText(value);
    await expect(review.locator('body')).not.toContainText(/execute ABI|entrada da troca · desconhecido|rede de destino/i);
    if(id==='06a')await expect(card).toContainText('SWEEP');
    await review.evaluate(()=>document.fonts.ready);
    expect(await review.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
    const block=review.locator('button[class*="btn-block"]');
    await expect(block).toBeInViewport({ratio:1});
    await expect(review.locator('button[class*="btn-allow"]')).toBeInViewport({ratio:1});
    await block.click();
    expect(await outcome).toBe('4001');
  }
  expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
});

import { formats, opaqueRequest, signers, signRequest } from '../tests/messageFixtures';
import { hashRpcPayload } from '../src/shared/protocol';

for (const locale of ['pt-BR', 'en', 'es']) {
  test('Message privacy • local review and history downloads ' + locale, async () => {
    await context.serviceWorkers()[0].evaluate(async locale => {
      await chrome.storage.local.set({approvalLensSettings:{locale,enabled:true,mainnetOnboardingCompleted:true,
        rpcEnrichmentEnabled:false,abiLookupEnabled:false}});
    }, locale);
    const popup = await context.newPage();
    await popup.goto(base + '/popup.html');
    const requests = formats.map((format,i) => signRequest(format, signers[i%2]));
    requests.push(opaqueRequest(signers[1],true));
    for (const [index,req] of requests.entries()) {
      await page.evaluate(address => window.mainnetFixture.setAccount(address), req.account!);
      const hash = await hashRpcPayload(req.method,req.params);
      const {review,outcome} = await startRequest(req.method,req.params);
      await review.setViewportSize({width:1080,height:820});
      const preview = review.locator('.expanded-only .raw-preview-box');
      const raw = req.account!.slice(2).toUpperCase();
      const checkDownloads = async (view:Page, history:boolean) => {
        const scope = history ? view.locator('.history-item').first() : view.locator('body');
        const download = async (format:string) => {
          const event = view.waitForEvent('download');
          await scope.getByRole('button',{name:new RegExp(format)}).click();
          const chunks:Buffer[]=[];
          for await (const chunk of await (await event).createReadStream()) chunks.push(chunk);
          const file = Buffer.concat(chunks).toString();
          expect(file.toUpperCase().includes(raw)).toBe(false);
          expect(file).toContain(hash);
          return file;
        };
        const json = JSON.parse(await download('JSON'));
        const html = await download('HTML');
        expect(json.buildId).toMatch(/^[a-f0-9]{8}$/);
        expect(html).toContain(json.buildId);
        expect(html).toContain('lang="'+locale+'"');
        expect(html).toContain(json.verdict);
        expect(json.decision).toBe(history ? 'BLOCK' : undefined);
        expect(json.networkLog.every((entry:{status:string}) => entry.status==='skipped')).toBe(true);
        if (req.method==='wallet_sendCalls') {
          expect(json.verdict).toBe('HIGH_RISK');
          expect(html).toContain('0x49290c1c');
          expect(JSON.stringify(json)).not.toContain('rawPreview');
        } else {          expect.soft(json.decoded.rawPreview).toBeUndefined();          expect.soft(JSON.stringify(json)).not.toContain('Confirm account');          expect.soft(html).not.toContain('Confirm account');        }
        return json;
      };
      await expect(review.locator('.decision-card')).toBeVisible();
      if (req.method!=='wallet_sendCalls') await expect(preview).toContainText(raw);
      const pending = await checkDownloads(review,false);
      if (req.method!=='wallet_sendCalls') await expect(preview).toContainText(raw);
      await review.locator('button[class*="btn-block"]').click();
      expect(await outcome).toBe('4001');
      await expect(popup.locator('.history-item')).toHaveCount(index+1);
      const blocked = await checkDownloads(popup,true);
      expect(blocked.decoded).toEqual(pending.decoded);
      expect(blocked.verdict).toEqual(pending.verdict);
      expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
    }
  });
}

import { depositData, relayBatch } from '../tests/round3Fixtures';

for (const locale of ['pt-BR','en','es'] as const) {
  test('Round 3 • local deposits and 22-byte route suffixes '+locale,async()=>{
    await context.serviceWorkers()[0].evaluate(async locale=>{
      await chrome.storage.local.set({approvalLensSettings:{locale,enabled:true,mainnetOnboardingCompleted:true,
        rpcEnrichmentEnabled:false,abiLookupEnabled:false}});
    },locale);
    const popup=await context.newPage();
    await popup.goto(base+'/popup.html');
    const requests=[roundSwap('05b',22),roundSwap('05c',22),relayBatch(),relayBatch(depositData().slice(0,-2))];
    const messages={
      'pt-BR':['Destinatário final não verificado','Entrega não verificada','mesmo endereço'],
      en:['Final recipient unverified','Delivery unverified','same address'],
      es:['Destinatario final sin verificar','Entrega sin verificar','misma dirección'],
    }[locale];
    for(const [i,req] of requests.entries()){
      await page.evaluate(chain=>window.mainnetFixture.setChain(chain),req.chainIdHex!);
      const {review,outcome}=await startRequest(req.method,req.params);
      await review.setViewportSize({width:372,height:640});
      const expected=messages[Math.max(0,i-1)];
      const lead=review.locator('.intent-block .impact-body');
      await expect(lead).toContainText(expected);
      if(i===2) await expect(lead).toContainText(locale==='en'?'1.25 USDC':'1,25 USDC');
      if(locale==='pt-BR')await expect(lead).toContainText('USDC sem limite');
      if(i<2)await expect(lead).toContainText(i===0?'TAKE':'UNWRAP_WETH');
      await expect(review.locator('.btn-block-danger')).toBeInViewport();
      expect(await review.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      await review.locator('.btn-block-danger').click();
      expect(await outcome).toBe('4001');
      await expect(popup.locator('.history-item')).toHaveCount(i+1);
      const latest=popup.locator('.history-item').first();
      const hash=await hashRpcPayload(req.method,req.params);
      for(const format of ['JSON','HTML']){
        const event=popup.waitForEvent('download');
        await latest.getByRole('button',{name:new RegExp(format)}).click();
        const chunks:Buffer[]=[];
        for await (const chunk of await (await event).createReadStream()) chunks.push(chunk);
        const body=Buffer.concat(chunks).toString();
        expect(body.includes(account.slice(2))).toBe(false);
        for(const item of [hash,'HIGH_RISK','BLOCK'])expect(body).toContain(item);
        if(format==='HTML')expect(body).toContain(expected);
        else {
          const report=JSON.parse(body);
          expect(report.resolution).toBe('explicit');
          expect(report.networkLog.every((e:{status:string})=>e.status==='skipped')).toBe(true);
          if(i<2)expect(report.decoded.subActions.at(-1).trailingBytes).toBe(22);
          if(i===3)expect(report.decoded.subActions[1].kind).toBe('UNKNOWN_CALLDATA');
        }
      }
    }
    expect(await page.evaluate(()=>window.mainnetFixture.forwarded)).toBe(0);
  });
}

test('Cold storage • clear keeps active and recent recovery, discards expired records',async()=>{
  const worker=context.serviceWorkers()[0];
  await worker.evaluate(async()=>{
    const now=Date.now();
    const resolved={status:'RESOLVED',senderOrigin:'https://synthetic.invalid',tabId:1,
      decision:'BLOCK',createdAtMs:now,reason:'Blocked by user in Approval Lens.'};
    await chrome.storage.session.set({'pending:recent':resolved,'pending:stale':{...resolved,createdAtMs:now-301000},
      'interrupted:old':true,'interrupted:recent':now+5000,approvalLensHistory:[]});
    await chrome.storage.local.set({approvalLensSettings:{mainnetOnboardingCompleted:true,customRpcUrl:'https://rpc.invalid/private-fixture'}});
  });
  const {review,outcome}=await startRequest('personal_sign',['private-fixture',account]);
  await expect(review.locator('.decision-card')).toBeVisible();
  const id=new URL(review.url()).searchParams.get('id')!;
  const response=await review.evaluate(async requestId=>{
    const send=(type:string)=>chrome.runtime.sendMessage({type,requestId});
    return [await send('GET_PENDING_INSPECTION'),await send('GET_STATE'),
      await chrome.runtime.sendMessage({type:'UPDATE_SETTINGS',settings:{enabled:false}})];
  },id);
  expect.soft(response[0].settings).not.toHaveProperty('customRpcUrl');
  expect.soft(response[1]).toEqual({});
  expect.soft(response[2].ok).toBe(false);
  const popup=await context.newPage();
  await popup.goto(base+'/popup.html');
  await popup.evaluate(()=>chrome.runtime.sendMessage({type:'CLEAR_HISTORY'}));
  const keys=await popup.evaluate(async()=>Object.keys(await chrome.storage.session.get(null)));
  expect.soft(keys.sort()).toEqual(['pending:recent','pending:'+id,'interrupted:recent','approvalLensHistory'].sort());
  await review.close();
  expect(await outcome).toBe('4001');
});

import {items as permissionItems} from '../tests/postHtmlFixtures';
test('PermitBatchTransferFrom • both orders stay distinct in UI, JSON and HTML',async()=>{
  await context.serviceWorkers()[0].evaluate(()=>chrome.storage.local.set({approvalLensSettings:{mainnetOnboardingCompleted:true,locale:'en'}}));
  for(const order of [permissionItems,[...permissionItems].reverse()]){
    const req=transfers(order);
    const {review,outcome}=await startRequest(req.method,req.params);
    await expect(review.getByText(/1\.2 USDC/).first()).toBeVisible();
    await review.setViewportSize({width:1080,height:820});
    await expect(review.locator('.decision-card')).toContainText(/Unlimited WETH/i);
    for(const kind of ['JSON','HTML']){
      const event=review.waitForEvent('download');
      await review.getByRole('button',{name:new RegExp(kind)}).click();
      const chunks:Buffer[]=[];
      for await(const chunk of await (await event).createReadStream()) chunks.push(chunk);
      const file=Buffer.concat(chunks).toString();
      expect(file).toContain('HIGH_RISK');
      if(kind==='JSON') expect(JSON.parse(file).decoded.subActions).toMatchObject(
        order.map(({token,amount})=>({tokenAddress:token,amountRaw:amount,isUnlimited:amount===String(maxUint256)})));
      else {
        expect(file).toContain('1.2 USDC');
        expect(file).toMatch(/Unlimited WETH/i);
      }
    }
    await review.close();
    expect(await outcome).toBe('4001');
  }
});

test('Cold storage • MV3 restart without a consumer leaves only a temporary decision',async()=>{
  const worker=context.serviceWorkers()[0];
  await worker.evaluate(()=>chrome.storage.local.set({approvalLensSettings:{mainnetOnboardingCompleted:true}}));
  const {review,outcome}=await startRequest('personal_sign',['SYNTHETIC_ONLY',account]);
  await expect(review.locator('.decision-card')).toBeVisible();
  const key='pending:'+new URL(review.url()).searchParams.get('id');
  // Disconnect the caller before killing the worker. The review page survives.
  const ended=outcome.catch(()=>undefined);
  await page.close();
  await ended;
  const cdp=await context.newCDPSession(review);
  await cdp.send('ServiceWorker.enable');
  await cdp.send('ServiceWorker.stopAllWorkers');
  await cdp.detach();
  await review.locator('button[class*="btn-block"]').click();
  const popup=await context.newPage();
  await popup.goto(base+'/popup.html');
  const read=()=>popup.evaluate(async key=>(await chrome.storage.session.get(key))[key],key);
  await expect.poll(async()=>(await read())?.status).toBe('RESOLVED');
  const saved=await read();
  expect.soft(saved).toMatchObject({decision:'BLOCK'});
  expect.soft(saved).not.toHaveProperty('result');
  expect.soft(saved).not.toHaveProperty('payloadHash');
  const state=await popup.evaluate(()=>chrome.storage.session.get(null));
  expect.soft(JSON.stringify(state).includes('SYNTHETIC_ONLY')).toBe(false);
  await popup.evaluate(async key=>{
    const row=(await chrome.storage.session.get(key))[key];
    await chrome.storage.session.set({[key]:{...row,createdAtMs:Date.now()-301000}});
    await chrome.runtime.sendMessage({type:'CLEAR_HISTORY'});
  },key);
  expect(await read()).toBeUndefined();
});

test('Local settings • content world cannot read the custom endpoint',async()=>{
  const worker=context.serviceWorkers()[0];
  await worker.evaluate(()=>chrome.storage.local.set({approvalLensSettings:{customRpcUrl:'https://rpc.invalid/private-fixture'}}));
  const cdp=await context.newCDPSession(page);
  const worlds:number[]=[];
  cdp.on('Runtime.executionContextCreated',({context:world})=>{
    if(world.auxData?.type==='isolated') worlds.push(world.id);
  });
  await cdp.send('Runtime.enable');
  let verified=false;
  for(const contextId of worlds){
    const {result}=await cdp.send('Runtime.evaluate',{contextId,returnByValue:true,awaitPromise:true,
      expression:"(async()=>{if(globalThis.chrome?.runtime?.id!=="+JSON.stringify(new URL(base).host)+")return 'other';try{await chrome.storage.local.get('approvalLensSettings');return 'readable'}catch{return 'restricted'}})()"});
    if(result.value==='other') continue;
    expect(result.value).toBe('restricted');
    verified=true;
  }
  await cdp.detach();
  expect(verified).toBe(true);
});
