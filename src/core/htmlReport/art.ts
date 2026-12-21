// Approved offline report artwork. Only static, authored SVG is interpolated.
export const icons = {
  logo: `<svg class="logo" role="img" aria-label="Approval Lens" xmlns="http://www.w3.org/2000/svg" width="376" height="48" viewBox="0 0 188 24" fill="none">
  <path d="M3 19L9 5L15 19" stroke="var(--ink)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M5.5 14C7.8 15.6 10.2 15.6 12.5 14" stroke="var(--bronze)" stroke-width="2" stroke-linecap="round"/>
  <text x="19" y="18.5" fill="var(--ink)" font-family="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif" font-weight="700" font-size="14.5" letter-spacing="1.2">PPR</text>
  <circle cx="64.5" cy="13.2" r="5.3" stroke="var(--bronze)" stroke-width="2"/>
  <path d="M62.5 11.4C63.6 10.4 65.4 10.4 66.5 11.4" stroke="var(--bronze)" stroke-width="1.5" stroke-linecap="round"/>
  <text x="73" y="18.5" fill="var(--ink)" font-family="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif" font-weight="700" font-size="14.5" letter-spacing="1.2">VAL</text>
  <text x="115" y="18.5" fill="var(--bronze)" font-family="-apple-system, BlinkMacSystemFont, 'Inter', 'Segoe UI', sans-serif" font-weight="600" font-size="14.5" letter-spacing="2.4">LENS</text>
</svg>`,
  sun: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></svg>`,
  moon: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M21 13.2A9.2 9.2 0 0 1 10.8 3a9.2 9.2 0 1 0 10.2 10.2Z"/></svg>`,
  globe: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><circle cx="12" cy="12" r="9.3"/><ellipse cx="12" cy="12" rx="4.1" ry="9.3"/><path d="M3 12h18"/></svg>`,
  ethereum: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M12 1 5 12l7 4 7-4-7-11zm0 0v15M5 15l7 8 7-8-7 4-7-4Z" fill="currentColor" stroke-width=".6"/></svg>`,
  wallet: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M20 9V7H5a2 2 0 0 1 0-4h12v4M3 5v13a2 2 0 0 0 2 2h15v-5"/><path d="M21 10h-4a2.5 2.5 0 0 0 0 5h4Z"/></svg>`,
  block: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="m5.7 5.7 12.6 12.6"/></svg>`,
  arrow: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M2 12h20m-7-7 7 7-7 7"/></svg>`,
  warning: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="m11 2-9 9v2l9 9h2l9-9v-2l-9-9zM12 7v6m0 3.3v.1"/></svg>`,
  clock: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/></svg>`,
  layers: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="m2 7 10-5 10 5-10 5L2 7zm0 5 10 5 10-5M2 17l10 5 10-5"/></svg>`,
  braces: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M9 3H8a2 2 0 0 0-2 2v4q0 3-3 3 3 0 3 3v4a2 2 0 0 0 2 2h1m6 0h1a2 2 0 0 0 2-2v-4q0-3 3-3-3 0-3-3V5a2 2 0 0 0-2-2h-1"/></svg>`,
  plus: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M5 12h14"/><path class="vertical" d="M12 5v14"/></svg>`,
  check: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="m5 12 4.5 4.5L19 7"/></svg>`,
  file: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><path d="M6 2h8l5 5v15H5V2Zm7 0v6h6M8 12h8m-8 4h5"/></svg>`,
  lock: `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.7"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 4v3"/></svg>`,
} as const;

const medallion = `<svg class="coin" aria-hidden="true" viewBox="-125 -110 250 220" fill="none"><g stroke="currentColor" stroke-width=".75" opacity=".46"><ellipse cx="0" cy="0" rx="59.0" ry="49.0" transform="rotate(-55)"/><ellipse cx="0" cy="0" rx="60.9" ry="49.7" transform="rotate(-51)"/><ellipse cx="0" cy="0" rx="62.7" ry="50.3" transform="rotate(-47)"/><ellipse cx="0" cy="0" rx="64.5" ry="51.0" transform="rotate(-43)"/><ellipse cx="0" cy="0" rx="66.4" ry="51.7" transform="rotate(-39)"/><ellipse cx="0" cy="0" rx="68.2" ry="52.4" transform="rotate(-35)"/><ellipse cx="0" cy="0" rx="70.1" ry="53.0" transform="rotate(-31)"/><ellipse cx="0" cy="0" rx="72.0" ry="53.7" transform="rotate(-27)"/><ellipse cx="0" cy="0" rx="73.8" ry="54.4" transform="rotate(-23)"/><ellipse cx="0" cy="0" rx="75.7" ry="55.0" transform="rotate(-19)"/><ellipse cx="0" cy="0" rx="77.5" ry="55.7" transform="rotate(-15)"/><ellipse cx="0" cy="0" rx="79.3" ry="56.4" transform="rotate(-11)"/><ellipse cx="0" cy="0" rx="81.2" ry="57.0" transform="rotate(-7)"/><ellipse cx="0" cy="0" rx="83.0" ry="57.7" transform="rotate(-3)"/><ellipse cx="0" cy="0" rx="84.9" ry="58.4" transform="rotate(1)"/><ellipse cx="0" cy="0" rx="86.8" ry="59.0" transform="rotate(5)"/><ellipse cx="0" cy="0" rx="88.6" ry="59.7" transform="rotate(9)"/><ellipse cx="0" cy="0" rx="90.5" ry="60.4" transform="rotate(13)"/><ellipse cx="0" cy="0" rx="92.3" ry="61.1" transform="rotate(17)"/><ellipse cx="0" cy="0" rx="94.2" ry="61.7" transform="rotate(21)"/><ellipse cx="0" cy="0" rx="96.0" ry="62.4" transform="rotate(25)"/><ellipse cx="0" cy="0" rx="97.8" ry="63.1" transform="rotate(29)"/><ellipse cx="0" cy="0" rx="99.7" ry="63.7" transform="rotate(33)"/><ellipse cx="0" cy="0" rx="101.6" ry="64.4" transform="rotate(37)"/><ellipse cx="0" cy="0" rx="103.4" ry="65.1" transform="rotate(41)"/><ellipse cx="0" cy="0" rx="105.2" ry="65.8" transform="rotate(45)"/><ellipse cx="0" cy="0" rx="107.1" ry="66.4" transform="rotate(49)"/><ellipse cx="0" cy="0" rx="109.0" ry="67.1" transform="rotate(53)"/><ellipse cx="0" cy="0" rx="110.8" ry="67.8" transform="rotate(57)"/><ellipse cx="0" cy="0" rx="112.7" ry="68.4" transform="rotate(61)"/><ellipse cx="0" cy="0" rx="114.5" ry="69.1" transform="rotate(65)"/><ellipse cx="0" cy="0" rx="116.3" ry="69.8" transform="rotate(69)"/><ellipse cx="0" cy="0" rx="118.2" ry="70.4" transform="rotate(73)"/><ellipse cx="0" cy="0" rx="120.1" ry="71.1" transform="rotate(77)"/><ellipse cx="0" cy="0" rx="121.9" ry="71.8" transform="rotate(81)"/><ellipse cx="0" cy="0" rx="123.8" ry="72.5" transform="rotate(85)"/><ellipse cx="0" cy="0" rx="125.6" ry="73.1" transform="rotate(89)"/><ellipse cx="0" cy="0" rx="127.5" ry="73.8" transform="rotate(93)"/></g><circle r="43" fill="var(--pod)" stroke="currentColor" stroke-width="1"/><circle r="36" fill="var(--metal)"/><g stroke="var(--pod)" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round">`;
const glyphs = {
  usdc: "M-10-23a25 25 0 0 0 0 46M10-23a25 25 0 0 1 0 46M0-18v5m0 26v5m8-26C6-16-9-15-9-6c0 8 18 3 18 12 0 9-16 10-18 1",
  permission: 'M-5 4a12 12 0 1 1 5-5L19-20l5 5-5 5-4-2-2 5-6 1-7 9M-15 11h.1',
  revoke: 'M-23 0a23 23 0 1 0 46 0 23 23 0 1 0-46 0M-16-16l32 32',
  swap: 'M-22-9h44l-10-10M22 9h-44l10 10',
  transfer: 'M-24 1 23-22 9 23-1 6-24 1ZM-1 6l24-28',
  stake: 'M0-25-15 0 0 8 15 0 0-25ZM-15 8 0 25 15 8 0 16Z',
  lending: 'M-23-9 0-23 23-9H-23ZM-16-2v17M0-2v17M16-2v17M-23 22h46',
  bridge: 'M-25 8h50M-18-18v37M18-18v37M-25 1l7-13Q0 14 18-12l7 13M-8 0v8M8 0v8',
  batch: 'M0-23-24-11 0 1 24-11ZM-24 0 0 12 24 0M-24 11 0 23 24 11',
  nft: 'M0-24-21-12v24L0 24l21-12v-24L0-24ZM-21-12 0 0 21-12M0 0v24',
  code: 'M-12-12-24 0l12 12M12-12 24 0 12 12M6-20-6 20',
  unknown: 'M-12-10a12 12 0 1 1 17 11Q0 4 0 10M0 20v1',
  danger: 'M0-24 22-15v12Q21 13 0 25-21 13-22-3v-12ZM0-11V3M0 11v1',
  signature: 'M-21 15l4-12 28-28 10 10-28 28ZM6-20l10 10M-21 23h42',
};
export type Illustration = keyof typeof glyphs;
export function illustrate(kind: Illustration) {
  return medallion + '<path d="' + glyphs[kind] + '"/></g></svg>';
}
