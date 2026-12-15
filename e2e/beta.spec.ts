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

test('verifies WCAG AA contrast, keyboard navigation, reduced-motion, and localized error/expired states', async () => {
  const popup = await context.newPage();
  await popup.goto(base + '/popup.html');
  await expect(popup.getByRole('checkbox')).toBeVisible();

  // 1. Keyboard-only onboarding navigation & focus-visible outline
  await popup.keyboard.press('Tab');
  const focusOutline = await popup.evaluate(() => {
    const el = document.activeElement;
    return el ? getComputedStyle(el).outlineStyle : 'none';
  });
  expect(focusOutline).not.toBe('none');
  await popup.keyboard.press('Space');
  await popup.keyboard.press('Tab');
  await popup.keyboard.press('Enter');
  await expect(popup.locator('.protection-title')).toContainText('Sepolia');

  // 2. Open an active review window and verify WCAG 2.2 AA contrast (>= 4.5:1) in Warm Oat Light & Nocturne Dark
  const { review, outcome } = await start();
  await review.setViewportSize({ width: 520, height: 760 });
  await review.getByRole('button', { name: 'Technical evidence' }).click();

  const checkContrast = async (targetPage: Page) =>
    targetPage.evaluate(() => {
      function parseRgb(str: string): [number, number, number, number] {
        const m = str.match(/rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)/);
        if (!m) return [0, 0, 0, 0];
        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
      }
      function effectiveBg(el: Element | null): [number, number, number] {
        let cur: Element | null = el;
        while (cur) {
          const [r, g, b, a] = parseRgb(getComputedStyle(cur).backgroundColor);
          if (a >= 0.95) return [r, g, b];
          cur = cur.parentElement;
        }
        const [r, g, b] = parseRgb(getComputedStyle(document.body).backgroundColor);
        return [r, g, b];
      }
      function lum([r, g, b]: [number, number, number]): number {
        const lin = [r, g, b].map((v) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
      }
      function ratio(fg: [number, number, number], bg: [number, number, number]): number {
        const l1 = Math.max(lum(fg), lum(bg));
        const l2 = Math.min(lum(fg), lum(bg));
        return (l1 + 0.05) / (l2 + 0.05);
      }

      const selectors = [
        '.request-title-main',
        '.impact-body',
        '.scope-disclosure-line',
        '.privacy-exec-note',
        '.forensic-ledger .kv-label',
        '.forensic-ledger .kv-val',
        '.forensic-ledger .list-plain li',
      ];
      const violations: string[] = [];
      for (const sel of selectors) {
        for (const node of Array.from(document.querySelectorAll(sel))) {
          const rect = node.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const [r, g, b] = parseRgb(getComputedStyle(node).color);
          const bg = effectiveBg(node);
          const cr = ratio([r, g, b], bg);
          if (cr < 4.5) {
            violations.push(`${sel}: ${cr.toFixed(2)}:1`);
          }
        }
      }
      return violations;
    });

  expect(await checkContrast(review)).toEqual([]);

  // Switch to Nocturne Dark via quick preferences popover, test Escape close, and re-verify AA contrast
  await review.getByRole('button', { name: /Language & appearance/i }).click();
  await review.getByRole('button', { name: 'Dark', exact: true }).click();
  await review.keyboard.press('Escape');
  await expect(review.getByRole('dialog')).toHaveCount(0);
  expect(await checkContrast(review)).toEqual([]);

  // 3. Reduced motion collapses CSS transition durations
  await review.emulateMedia({ reducedMotion: 'reduce' });
  const drawerTransitionSec = await review.evaluate(() => {
    const el = document.querySelector('.drawer-grid');
    return el ? Number.parseFloat(getComputedStyle(el).transitionDuration) : 1;
  });
  expect(drawerTransitionSec).toBeLessThanOrEqual(0.001);

  // 4. Switch language to PT-BR & ES and verify interrupted alert localization, then expired view
  await review.getByRole('button', { name: /Language & appearance/i }).click();
  await review.getByRole('button', { name: 'PT', exact: true }).click();
  await review.keyboard.press('Escape');
  await page.evaluate(() => window.fixture.change('chainChanged'));
  await expect(review.getByRole('alert')).toContainText('Revisão interrompida');
  expect(await outcome).toBe('4001');

  const expiredPage = await context.newPage();
  await expiredPage.goto(base + '/review.html?id=nonexistent');
  await expect(expiredPage.getByRole('alert')).toContainText('Nenhuma inspeção ativa');
  await expiredPage.getByRole('button', { name: /Idioma e aparência/i }).click();
  await expiredPage.getByRole('button', { name: 'ES', exact: true }).click();
  await expect(expiredPage.getByRole('alert')).toContainText('No se encontró ninguna inspección activa');
});
