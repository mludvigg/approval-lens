# Offline HTML exports

Branch `feat/offline-html-reports` starts at Founder Acceptance commit `35edff8` (build `#48cd1b57`). The approved visual reference is `Approval-Lens-Aave.html`. Only the static SVG artwork and styles were adapted from it. The original founder files and generated reports stay outside Git.

## Internal QA · #9a806c86

Personal signatures and unrecognized typed messages remain readable during the local review. Both the JSON and offline HTML exporters omit message previews, free-form arguments, type names and sign-in identifiers, including nested actions and records created by older versions. Domain mismatch warnings retain their severity without echoing the supplied domain. There is no opt-in to include personal text. Previously downloaded files remain unchanged. Origins, hashes, public contracts and amounts can still identify an interaction.

## Render and review

Both review and session history load [the HTML renderer](../src/core/htmlReport/render.ts) on demand with the selected locale and a `SanitizedReport`. The existing [v1 sanitizer and JSON export](../src/core/report.ts) supply the data. The renderer has no access to wallet requests, RPC providers, extension storage or unsanitized parameters. A pending review has no recorded decision. A history decision describes Approval Lens alone.

Run `node scripts/preview-html-reports.mjs --check` from the repository root. Open `report-previews/index.html` to compare the seven synthetic cases in EN, PT-BR and ES. Each HTML has a matching JSON. The check also writes PT-BR desktop and mobile captures plus A4 PDFs and checks all 21 HTML files in offline Chromium with page scripts disabled. Omit `--check` to regenerate only the HTML and JSON examples and their index.

For a clean comparison, run `npm run typecheck`, `npm test` and the Playwright suite against builds in an isolated checkout. Keep the release folders and the frozen unpacked builds intact.

## Review boundaries

- Individual grants come from nested decoded actions. An allowance batch can have different amounts and expirations. A batch-wide maximum never establishes an individual amount. Legacy `PermitBatchTransferFrom` can retain only the first token and amount. The report marks incomplete coverage and cannot recover missing items. The [historical blocker](../KNOWN_LIMITATIONS.md) applies to #48cd1b57. Current records retain per-item data in both tested orders.
- Current allowance is shown in the comparison only for matching direct approvals with a recorded owner, spender, token and chain. Missing decimal metadata leaves raw units. Contract labels and proxy observations come from the sanitized record.
- Built-in copy, dates, amounts, findings and audit labels use the selected locale. Protocol identifiers, hashes, source identifiers and provider-supplied text can retain their original language. Public addresses, amounts and sanitized previews can still be identifying. Inspect exports before sharing.
- Theme switching uses CSS and a checkbox. The technical disclosures use native HTML. Automatic print expansion was verified in Chromium. Other print engines may require opening the disclosures manually.
- No transaction simulation, signing, broadcasting, wallet access or live protocol verification is part of the preview workflow.
