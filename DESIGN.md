# Approval Lens — Design System & Security UX Specification (`DESIGN.md`)

> **Status:** Approved Closed Beta Release Candidate (`v0.5.0-rc`)
> **Creative Direction:** **Optical Precision**
> **Primary Palettes:** **Warm Oat Daytime** (Default) · **Warm Oat Nocturne** (`Light` / `Dark` / `System`)
> **Brand Identity:** Original Custom `APPROVAL LENS` Wordmark + **`Optical O`** Standalone Brandmark

---

## 1. Design Philosophy: Optical Precision

Approval Lens is a pre-signature security instrument for inspecting EVM permissions, origin context, and structural risks before a wallet signs. Its interface follows **Optical Precision** — communicating quiet confidence, forensic honesty, restraint, and zero visual clutter:

* **One focal highlight per screen:** Reserve surface contrast (`Oat` / `Warm Taupe`) for the single primary consequence or privacy mode pod. Organize supporting rows with alignment, whitespace, and hairline dividers rather than nested bordered cards or pill badges.
* **Brand separated from risk:** Warm Bronze belongs exclusively to the Approval Lens identity and interactive navigation/focus cues. Security states (`Danger`, `Warning`, `Info`, `Recognized`) use brand-independent semantic colors paired with an authored Monoline icon and explicit text label.
* **Truthful uncertainty & verifiable privacy:** Never imply `"100% Safe"`, never present simulated balance diffs the engine cannot compute, never conflate *configured* external lookup paths with *executed* network requests, and ensure mandatory critical acknowledgments accurately state what the analyzer actually established.

---

## 2. Brand Identity & Logo System

### 2.1 Primary Wordmark (Preserved Shipped Geometry)
The custom **`APPROVAL LENS`** SVG wordmark (`OpticalCrestWordmark` in [src/ui/brand.tsx](./src/ui/brand.tsx)) is the institutional signature in extension headers and public materials. Its geometry, kerning, concave lens-arc crossbar on **`A`**, and circular optical aperture + upper reflection arc on **`O`** remain untouched across themes:
* **Daytime (`Warm Oat`):** Primary letters in `Espresso #25221D`; optical `A`-arc, `O`-aperture, and `LENS` in `Warm Bronze #BF7957`.
* **Nighttime (`Warm Oat Nocturne`):** Primary letters in `Warm Ivory #F3ECE2`; optical `A`-arc, `O`-aperture, and `LENS` in `Nocturne Bronze #DDA688`.
* **Header Usage Rule:** In extension headers (`popup.html` and `review.html`), the wordmark stands cleanly on its own without placing a second brand icon beside the custom `A`.

### 2.2 Standalone Brandmark: `Optical O`
For compact contexts where no text appears—the Chrome extension toolbar (`16px` / `32px` Retina), extension manager (`48px`), Chrome Web Store badge (`128px`), and favicons—Approval Lens uses **`Optical O`**, derived directly from the stylized **`O`** of the wordmark (circular optical aperture ring + upper concave reflection arc).
* **Toolbar Container Tile (`16 / 32 / 48 / 128px`):** To ensure crisp contrast on **both** Light Chrome (`#F1F3F4`) and Dark Chrome (`#202124`) browser toolbars alongside third-party extension icons, the raster toolbar icon sits inside a dark warm-espresso squircle (`#221E1B`) with a subtle warm-bronze perimeter keyline (`#6E503F`), framing the `Optical O` ring (`#DDA688`) and inner focal reflection arc (`#FAF7F2`).

---

## 3. Color System & WCAG 2.2 Functional Tokens

Warm Oat Light is the default first-run appearance (`Light`, `Dark`, and `System` are configurable in `Settings`). Every text and control pairing meets **WCAG 2.2 AA** (`>= 4.5:1` for body/small text, `>= 3:1` for non-text UI components and large display values).

### 3.1 Warm Oat Daytime (`[data-theme="light"]` — Default)

| Token | HEX / Value | Role | WCAG 2.2 Verification |
| :--- | :--- | :--- | :--- |
| `--bg` | `#EEE8DC` | Outer browser backdrop (wide viewport) | — |
| `--sheet-bg` | `#FAF7F2` | **Porcelain** — Primary extension window canvas | `14.83:1` with `--text` |
| `--surface-pod` | `#EEE8DC` | **Oat** — Single focal measure / privacy mode pod | `12.99:1` with `--text` |
| `--surface` | `#FFFFFF` | **White** — Elevated buttons, inputs, popovers | `15.90:1` with `--text` |
| `--text` | `#25221D` | **Espresso** — Primary ink | AAA across all light surfaces |
| `--muted` | `#6B6359` | **Warm Stone** — Secondary ink on Porcelain/Subtle/White | `5.54:1` AA on `#FAF7F2`, `5.17:1` AA on `#F4EFE6` |
| `--muted-on-pod` | `#675E53` | **Deep Stone** — Secondary ink inside Oat `#EEE8DC` pods | `5.21:1` AA on `#EEE8DC` *(replaces `#746D63` `4.19:1`)* |
| `--brand-graphic` | `#BF7957` | **Warm Bronze** — Original wordmark & `Optical O` graphic | `3.23:1` non-text graphic contrast |
| `--brand-link` | `#854C32` | **Burnished Bronze** — Interactive text links & `:focus-visible` | `6.39:1` AA on Porcelain, `5.59:1` AA on Oat |
| `--divider` | `rgba(37, 34, 29, 0.10)` | Hairline row and section separators | — |
| `--border` | `rgba(37, 34, 29, 0.16)` | Interactive control & input outlines | — |

### 3.2 Warm Oat Nocturne (`[data-theme="dark"]`)

| Token | HEX / Value | Role | WCAG 2.2 Verification |
| :--- | :--- | :--- | :--- |
| `--bg` | `#151311` | Outer browser backdrop (wide viewport) | — |
| `--sheet-bg` | `#1D1A18` | **Warm Charcoal** — Primary extension window canvas | `14.76:1` with `--text` |
| `--surface-pod` | `#2C2520` | **Warm Taupe** — Single focal measure / privacy mode pod | `11.88:1` with `--text` |
| `--surface` | `#25201C` | Elevated buttons, inputs, popovers | `13.20:1` with `--text` |
| `--text` | `#F3ECE2` | **Warm Ivory** — Primary ink | AAA across all dark surfaces |
| `--muted` | `#C6B9AC` | **Taupe Stone** — Secondary ink on Charcoal | `9.01:1` AAA on `#1D1A18` |
| `--muted-on-pod` | `#C6B9AC` | **Taupe Stone** — Secondary ink on Warm Taupe pods | `7.85:1` AAA on `#2C2520` |
| `--brand-graphic` | `#DDA688` | **Nocturne Bronze** — Wordmark & `Optical O` graphic | `8.15:1` AAA on `#1D1A18` |
| `--brand-link` | `#DDA688` | **Nocturne Bronze** — Interactive links & `:focus-visible` | `7.10:1` AAA on `#2C2520` |
| `--divider` | `rgba(243, 236, 226, 0.10)` | Hairline row and section separators | — |
| `--border` | `rgba(243, 236, 226, 0.16)` | Interactive control & input outlines | — |

### 3.3 Brand-Independent Semantic Risk Tokens
Every semantic state must pair color with an authored `16px` Monoline SVG icon and text label. In Nocturne, Danger uses a **Restrained Dusty Rose & Deep Burgundy** pairing rather than bright pastel pink so high-risk states remain authoritative, legible, and distinct from Warm Bronze.

| Semantic State | Daytime (`Warm Oat`) | Nocturne (`Warm Charcoal`) | Usage & Contrast |
| :--- | :--- | :--- | :--- |
| **Danger** (`CRITICAL` / `KNOWN_MALICIOUS` / `HIGH_RISK` CTA) | Ink `#982C47` · Surface `#F7E3E8` · Button `#982C47` (`#FFFFFF` text) | Ink **`#E598A6`** (Dusty Rose) · Surface **`#311E24`** · Button **`#8A2E43`** (Deep Burgundy, `#F8F1F2` text, `rgba(229,152,166,0.34)` border) | Light `6.14:1`–`7.54:1` · Dark `6.99:1`–`7.73:1` |
| **Warning / Attention** (`MEDIUM` / `UNANALYZED` / `Paused`) | Ink `#744916` · Surface `#FAECD8` | Ink `#FFD39B` · Surface `#3D3022` | Light `6.67:1` · Dark `9.15:1` |
| **Information** (`INFO` / Neutral Evidence) | Ink `#275979` · Surface `#E4EFF6` | Ink `#AFDDF5` · Surface `#253846` | Light `6.44:1` · Dark `8.36:1` |
| **Positive / Recognized** (`Protection enabled` / `UNDERSTOOD`) | Ink `#285F45` · Surface `#E5F0E9` | Ink `#A5DFC1` · Surface `#23382F` | Light `6.39:1` · Dark `8.30:1` *(Never labeled "100% Safe")* |

---

## 4. Complementary Typographic System

### 4.1 Product UI Typography (Operate Mode)
* **UI Sans Family:** `'Geist', 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif` (`font-variant-numeric: tabular-nums` globally).
* **Technical Monospace Family:** `'Geist Mono', 'SF Mono', 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace` — used strictly for wallet/contract addresses, function selectors, raw uint256 units, chain IDs, and SHA-256 digests.
* **Fixed Product Type Scale:**
  * `--text-focal` (`26px` / `1.18` line-height / `600` weight / `-0.02em` tracking): Primary requested limit or batch consequence inside the focal pod (`Unlimited USDC`, `100 USDC`, `Unknown effect`).
  * `--text-title` (`19px` / `1.26` line-height / `600` weight / `-0.015em` tracking / `text-wrap: balance`): Concrete transaction or permission intent (`Unlimited spending approval`, `Spending cap request`).
  * `--text-body` (`13px` / `1.48` line-height / `400` weight / `text-wrap: pretty`): Plain-language consequence statement and risk explanations.
  * `--text-label` (`12.5px` / `1.4` line-height / `500–600` weight): Key-value row labels, section titles, and primary action buttons.
  * `--text-meta` (`11.5px` / `1.4` line-height / `400–600` weight): Context metadata, pod captions, scope disclosures, and technical drawer entries.
* **Split-Contrast Address Typography:** Truncated addresses highlight the leading 6 characters (`0x91c2`) and trailing 4 characters (`aB40`) at `600` weight around a muted ellipsis (`…`) to support rapid anti-poisoning verification.

### 4.2 Marketing & Public Identity Typography (Persuade / Read Mode)
* Public landing heroes, editorial documentation headers, and release announcements pair the same Warm Oat palette and UI sans body with expressive editorial serif headlines (`'Newsreader', 'Iowan Old Style', 'Charter', Georgia, serif` at `400–500` weight, `1.15` line-height). Serif faces never appear inside extension controls or data rows.

---

## 5. Spatial Grid, Radii, Iconography & Window Proportions

* **4px Spatial Scale:** `4px`, `8px`, `12px`, `16px`, `20px`, `24px`, `32px`.
* **Restrained Radius Scale:**
  * `--radius-sm: 6px` — Inline copy buttons, segmented preference controls, code tags.
  * `--radius-md: 8px` — Primary `Block request` and `Proceed to wallet` buttons, acknowledgment box, text inputs.
  * `--radius-lg: 12px` — Single focal measure pod (`Oat` / `Warm Taupe`) and forensic drawer container.
  * *(Avoid `999px` pill shapes on primary buttons or multi-item header badges.)*
* **Monoline Iconography:** Consistent `1.5px`–`1.7px` stroke authored SVGs at `16px` and `20px`. Unicode symbols or emoji (`⊘`, `🔒`, `🌐`) are prohibited in product UI.
* **Extension Window Dimensions:**
  * **Toolbar Popup (`popup.html`):** `372px` width (fits Chrome MV3 popup ceiling `<= 600px` cleanly with scrollable session history).
  * **Isolated Review Window (`review.html`):** Spawned at `520 × 760px` (`chrome.windows.create({ type: 'popup', width: 520, height: 760 })`), designed compact-first for `420–540px` single-column inspection with sticky decision actions, and adapting cleanly to a centered 2-column forensic layout when resized `>= 780px`.

---

## 6. Purposeful Motion & Accessibility (`emil-design-eng`)

All product transitions stay within **`120–220ms`** using custom curves (`--ease-out: cubic-bezier(0.23, 1, 0.32, 1)` and `--ease-drawer: cubic-bezier(0.32, 0.72, 0, 1)`):
1. **Settings Slide Navigation (`popup.html`):** Navigating to `Settings ›` and back (`‹ Back`) uses a `180ms var(--ease-out)` horizontal `8px` translate + opacity transition to preserve spatial orientation.
2. **Technical Evidence Expansion (`review.html`):** Uses CSS Grid row interpolation (`grid-template-rows: 0fr → 1fr`, `190ms var(--ease-drawer)`) with opacity (`160ms var(--ease-out)`) so content expands smoothly without layout jumps.
3. **Origin-Aware Quick Preferences Popover (`review.html`):** Scales from `0.96 → 1` with `transform-origin: top right` over `140ms var(--ease-out)`.
4. **Tactile Button & Checkbox Feedback:** Interactive buttons respond to `:active:not(:disabled)` with `transform: scale(0.98)` (`130ms var(--ease-out)`); hover states are gated behind `@media (hover: hover) and (pointer: fine)`.
5. **Zero Decorative Delays:** Never animate page-load entrances on security warnings, never pulse or bounce risk alerts, and collapse all motion durations under `@media (prefers-reduced-motion: reduce)`.

---

## 7. Non-Negotiable Security UX Requirements

1. **Toolbar Popup as Control Center:** Opening the toolbar popup displays **Protection status** (with immediate `Re-enable` action when paused), **Effective privacy mode**, **Session activity**, and **`Settings ›`** (housing Protection, RPC, Sourcify/4byte, Appearance `Light/Dark/System`, and Language `EN/PT-BR/ES`).
2. **Truthful Privacy Separation:** Never display `"Local only"` or `"0 network calls"` as the configuration state when Sourcify/4byte ABI lookup is enabled with RPC disabled. Always distinguish **Configured external paths** (`Local only` vs. `RPC off · Sourcify / 4byte available`) from **Executed queries in this inspection** (`0 external queries executed` vs. `N queries executed`).
3. **Strict 6-Level Review Order:**
   1. Request origin (plus cross-origin frame context), network, and account.
   2. Semantic risk/status eyebrow + concrete permission or transaction intent.
   3. Plain-language asset consequence + **Single Focal Measure Pod** (`Requested spending limit`, `Greatest batch consequence`, or `Determined effect`) with spender/target and signature-vs-permission duration.
   4. Deduplicated plain-language security findings sorted strictly `CRITICAL → HIGH → MEDIUM → LOW → INFO`.
   5. Always-visible analysis scope disclosure (`Permission analysis only. No EVM simulation performed. Never 100% safe.`) + progressive `Technical evidence` disclosure (`+ / −`) containing raw parameters, frozen SHA-256 digest, full limitation bullets, and network/privacy audit log.
   6. Finding-accurate Mandatory Critical Acknowledgment (un-preselected, outside collapsible sections, locking `Proceed to wallet` until checked) + clear `Block request` and `Proceed to wallet` actions.
4. **Batch Consequence Priority:** Multi-operation requests (`MULTICALL`, `wallet_sendCalls`, `PERMIT2_BATCH`) elevate their highest-severity permission (e.g., hidden unlimited token approval) into the primary focal pod ahead of proxy/EOA metadata and list nested operations in execution order.
5. **Forensic Acknowledgment Accuracy:** Critical acknowledgment checkboxes dynamically reflect what the analyzer actually established (`known malicious intel match`, `zero-payment order transfer`, `EIP-7702 EOA code delegation`, or `unverifiable 32-byte eth_sign digest`), never asserting an unestablished malicious outcome.
