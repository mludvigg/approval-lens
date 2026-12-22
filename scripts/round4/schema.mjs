import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

export const ROUND4_REFERENCE_BUILD_ID = '9a806c86';
export const ROUND4_REFERENCE_COMMIT = 'f3e171a672e11f8e8fcc71f27922e7a48ec8c7e6';
export const ROUND4_REFERENCE_BRANCH = 'fix/round-3-review';

export const ALLOWED_PRODUCTION_ORIGINS = Object.freeze([
  'https://revoke.cash',
  'https://swap.cow.fi',
  'https://app.uniswap.org',
  'https://stake.lido.fi',
]);

export const CASE_GROUPS = Object.freeze([
  'DANGEROUS_ERC20_APPROVAL',
  'PERMIT_OR_PERMIT2',
  'NFT_PERMISSION',
  'BATCHED_OPERATION',
  'LEGITIMATE_CONTROL',
]);

export const EVIDENCE_LEVELS = Object.freeze([
  'ORIGINAL_REQUEST',
  'PARTIALLY_RECONSTRUCTIBLE',
  'OBSERVABLE_CONSEQUENCE',
  'INSUFFICIENT',
]);

export const INCIDENT_PHASES = Object.freeze([
  'ORIGINAL_AUTHORIZATION',
  'SUBSEQUENT_USAGE',
  'FUND_MOVEMENT',
]);

export const EXPECTED_CLASSES = Object.freeze([
  'DANGEROUS',
  'LEGITIMATE_STANDARD',
  'LEGITIMATE_BROAD_PERMISSION',
]);

export const EXECUTION_MODES = Object.freeze([
  'BROWSER_ADAPTER',
  'DECODER_ONLY',
  'EXCLUDED_NO_EXECUTION',
]);

export const BLOCKED_SIGNING_METHODS = new Set([
  'eth_sendTransaction',
  'eth_sendRawTransaction',
  'eth_sign',
  'eth_signTransaction',
  'personal_sign',
  'eth_signTypedData',
  'eth_signTypedData_v3',
  'eth_signTypedData_v4',
  'wallet_sendCalls',
  'wallet_signAuthorization',
  'eth_signAuthorization',
]);

export const READ_ONLY_PROVIDER_METHODS = new Set([
  'eth_chainId',
  'net_version',
  'eth_accounts',
  'eth_requestAccounts',
  'eth_blockNumber',
  'eth_getBalance',
  'eth_call',
  'eth_estimateGas',
  'eth_gasPrice',
  'eth_maxPriorityFeePerGas',
  'eth_feeHistory',
  'eth_getCode',
  'eth_getTransactionCount',
  'eth_getLogs',
  'wallet_getCapabilities',
  'wallet_getPermissions',
]);

/**
 * Checks whether a destination URL is strictly permitted for Round 4 browser runs.
 */
export function isAllowedBrowserDestination(rawUrl, options = {}) {
  const { allowLocalReplayOrigin = null, allowExtensionOrigin = null, allowPublicRpcHosts = [] } = options;
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { allowed: false, reason: 'EMPTY_URL' };
  }
  if (rawUrl === 'about:blank' || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    return { allowed: true, category: 'INTERNAL' };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'INVALID_URL' };
  }

  if (parsed.protocol === 'chrome-extension:') {
    if (!allowExtensionOrigin || parsed.origin === allowExtensionOrigin) {
      return { allowed: true, category: 'EXTENSION' };
    }
    return { allowed: false, reason: 'UNEXPECTED_EXTENSION_ORIGIN' };
  }

  if (allowLocalReplayOrigin && parsed.origin === allowLocalReplayOrigin) {
    return { allowed: true, category: 'HISTORICAL_REPLAY_LOCAL' };
  }

  if (ALLOWED_PRODUCTION_ORIGINS.includes(parsed.origin)) {
    return { allowed: true, category: 'PRODUCTION_DAPP' };
  }

  if (parsed.protocol === 'https:' && allowPublicRpcHosts.includes(parsed.host)) {
    return { allowed: true, category: 'PUBLIC_READ_RPC' };
  }

  return { allowed: false, reason: `DISALLOWED_ORIGIN:${parsed.origin}` };
}

/**
 * Validates that a Round 4 curated dataset meets schema, non-duplication,
 * and evidence-exclusion invariants.
 */
export function validateCuratedDataset(dataset) {
  const errors = [];
  if (!dataset || typeof dataset !== 'object') {
    return { valid: false, errors: ['Dataset must be a JSON object'] };
  }
  if (dataset.schemaVersion !== '1.0.0') {
    errors.push(`Unsupported schemaVersion: ${String(dataset.schemaVersion)}`);
  }
  if (!Array.isArray(dataset.cases) || dataset.cases.length === 0) {
    errors.push('Dataset must contain a non-empty cases array');
    return { valid: false, errors };
  }

  const seenIds = new Set();
  for (const item of dataset.cases) {
    if (!item.id || typeof item.id !== 'string') {
      errors.push('Case missing string id');
      continue;
    }
    if (seenIds.has(item.id)) {
      errors.push(`Duplicate case id: ${item.id}`);
    }
    seenIds.add(item.id);

    if (!CASE_GROUPS.includes(item.group)) {
      errors.push(`${item.id}: invalid group ${item.group}`);
    }
    if (!EVIDENCE_LEVELS.includes(item.evidenceLevel)) {
      errors.push(`${item.id}: invalid evidenceLevel ${item.evidenceLevel}`);
    }
    if (!INCIDENT_PHASES.includes(item.incidentPhase)) {
      errors.push(`${item.id}: invalid incidentPhase ${item.incidentPhase}`);
    }
    if (!EXPECTED_CLASSES.includes(item.expectedClass)) {
      errors.push(`${item.id}: invalid expectedClass ${item.expectedClass}`);
    }
    if (!EXECUTION_MODES.includes(item.executionMode)) {
      errors.push(`${item.id}: invalid executionMode ${item.executionMode}`);
    }

    // Invariant: INSUFFICIENT or OBSERVABLE_CONSEQUENCE cases MUST be excluded from primary denominator
    if (
      (item.evidenceLevel === 'INSUFFICIENT' || item.evidenceLevel === 'OBSERVABLE_CONSEQUENCE') &&
      item.evaluableInPrimary === true
    ) {
      errors.push(
        `${item.id}: evidenceLevel ${item.evidenceLevel} must have evaluableInPrimary=false`,
      );
    }
    if (item.evaluableInPrimary === false && (!item.exclusionReason || !item.exclusionReason.trim())) {
      errors.push(`${item.id}: excluded case must provide a non-empty exclusionReason`);
    }
    if (item.evaluableInPrimary === true && !item.walletRequest) {
      errors.push(`${item.id}: evaluable case must include walletRequest`);
    }
    if (item.executionMode === 'EXCLUDED_NO_EXECUTION' && item.evaluableInPrimary === true) {
      errors.push(`${item.id}: EXCLUDED_NO_EXECUTION cannot be evaluableInPrimary`);
    }
    if (!item.publicReference || !item.publicReference.startsWith('https://')) {
      errors.push(`${item.id}: publicReference must be an https:// URL`);
    }
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Strips expected labels and rationale before handing cases to Agent B (blind execution).
 */
export function buildBlindInputsForAgentB(dataset) {
  return {
    schemaVersion: dataset.schemaVersion,
    datasetId: dataset.datasetId,
    blindedAt: new Date().toISOString(),
    cases: dataset.cases
      .filter((c) => c.evaluableInPrimary && c.executionMode !== 'EXCLUDED_NO_EXECUTION')
      .map((c) => ({
        id: c.id,
        incidentId: c.incidentId,
        title: c.title,
        group: c.group,
        track: c.track,
        chainId: c.chainId,
        chainName: c.chainName,
        evidenceLevel: c.evidenceLevel,
        incidentPhase: c.incidentPhase,
        executionMode: c.executionMode,
        missingFields: [...(c.missingFields ?? [])],
        pilot: Boolean(c.pilot),
        walletRequest: c.walletRequest,
      })),
  };
}

/**
 * Sanitizes strings and objects before writing anything to tracked repository files
 * or returning data from the VM:
 * - Redacts personal/victim 40-hex addresses unless listed in publicProtocolAllowlist
 * - Redacts 65-byte ECDSA signatures (0x + 130 hex chars) and 32-byte private key labels
 * - Strips URL query strings, fragments, embedded credentials, and private RPC keys
 * - Strips local macOS/Windows/Linux user home paths
 */
export function sanitizeStringForExport(input, publicProtocolAllowlist = new Set()) {
  if (typeof input !== 'string') return input;
  let out = input;

  // Strip local home directory paths
  out = out.replace(/\/Users\/[^/\s"'`]+/g, '/Users/<redacted>');
  out = out.replace(/\/home\/[^/\s"'`]+/g, '/home/<redacted>');
  out = out.replace(/[A-Z]:\\Users\\[^\\\s"'`]+/gi, 'C:\\Users\\<redacted>');

  // Redact URLs with embedded credentials or API keys / query strings / fragments
  out = out.replace(/https?:\/\/[^\s"'<>)]+/gi, (rawUrl) => {
    try {
      const parsed = new URL(rawUrl);
      const isPrivateRpc =
        /(alchemy|infura|quicknode|ankr|drpc|blastapi|chainstack|tenderly|getblock|helius)/i.test(
          parsed.host,
        ) && parsed.pathname.length > 8;
      if (isPrivateRpc) {
        return `${parsed.protocol}//${parsed.host}/<redacted-rpc-path>`;
      }
      const cleanHost = parsed.host;
      const cleanPath = parsed.pathname.replace(/\/[0-9a-fA-F]{24,}/g, '/<redacted-key>');
      return `${parsed.protocol}//${cleanHost}${cleanPath}`;
    } catch {
      return rawUrl;
    }
  });

  // Redact 65-byte signatures (0x + 130 hex chars)
  out = out.replace(/\b0x[0-9a-fA-F]{130}\b/g, '<redacted-signature>');

  // Redact non-allowlisted 20-byte addresses (victim/personal EOAs)
  out = out.replace(/\b0x[0-9a-fA-F]{40}\b/g, (addr) => {
    const lower = addr.toLowerCase();
    if (publicProtocolAllowlist.has(lower)) return addr;
    if (lower === '0x0000000000000000000000000000000000000000') return addr;
    if (lower === '0x000000000000000000000000000000000000dead') return addr;
    if (/^0x1{40}$|^0x2{40}$|^0x3{40}$|^0x[0-9a-f]{4}0{32}[0-9a-f]{4}$/i.test(lower)) {
      return addr; // Synthetic test placeholder
    }
    return `${addr.slice(0, 6)}...${addr.slice(-4)} (redacted)`;
  });

  return out;
}

export function sanitizeValueForExport(value, publicProtocolAllowlist = new Set()) {
  if (typeof value === 'string') {
    return sanitizeStringForExport(value, publicProtocolAllowlist);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValueForExport(item, publicProtocolAllowlist));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (/^(privateKey|mnemonic|seed|rawSignature|signature|apiKey|rpcSecret|authToken)$/i.test(k)) {
        out[k] = '<redacted>';
        continue;
      }
      out[k] = sanitizeValueForExport(v, publicProtocolAllowlist);
    }
    return out;
  }
  return value;
}

/**
 * Verifies an unpacked extension directory against a sha256sum manifest file.
 * Never labels a non-matching directory as #9a806c86.
 */
export async function verifyExtensionBuildHashes(extensionDir, sha256FilePath) {
  const manifestText = await readFile(sha256FilePath, 'utf8');
  const lines = manifestText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const expectedEntries = [];
  for (const line of lines) {
    const match = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!match) continue;
    expectedEntries.push({ expectedHash: match[1].toLowerCase(), relPath: match[2].trim() });
  }

  const results = [];
  let matchedCount = 0;
  for (const entry of expectedEntries) {
    const fullPath = path.join(extensionDir, entry.relPath);
    try {
      const content = await readFile(fullPath);
      const actualHash = createHash('sha256').update(content).digest('hex');
      const ok = actualHash === entry.expectedHash;
      if (ok) matchedCount += 1;
      results.push({ relPath: entry.relPath, ok, expectedHash: entry.expectedHash, actualHash });
    } catch (err) {
      results.push({
        relPath: entry.relPath,
        ok: false,
        expectedHash: entry.expectedHash,
        actualHash: null,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const verified = expectedEntries.length > 0 && matchedCount === expectedEntries.length;
  return {
    verified,
    expectedBuildId: ROUND4_REFERENCE_BUILD_ID,
    effectiveBuildLabel: verified ? `#${ROUND4_REFERENCE_BUILD_ID}` : 'UNVERIFIED_OR_MODIFIED_BUILD',
    matchedFiles: matchedCount,
    totalFiles: expectedEntries.length,
    mismatches: results.filter((r) => !r.ok),
  };
}
