import communityDomainsData from '../data/community-domains.json';
import reputationData from '../data/reputation.json';

export interface MaliciousDomainMatch {
  domain: string;
  label: string;
  reason: string;
  feedSource?: string;
}

export interface MaliciousAddressMatch {
  address: string;
  label: string;
  reason: string;
}

export type KnownContractRole =
  | 'permit2_escrow'
  | 'eth_flow'
  | 'relay_depository'
  | 'dex_router'
  | 'lending_pool'
  | 'liquid_staking'
  | 'settlement_relayer'
  | 'bridge_inbox'
  | 'nft_marketplace'
  | 'multicall_router'
  | 'wrapped_native'
  | 'canonical_token';

export const RECOGNIZED_DEFI_SPENDER_ROLES: ReadonlyArray<KnownContractRole> = [
  'permit2_escrow',
  'dex_router',
  'lending_pool',
  'liquid_staking',
  'settlement_relayer',
  'bridge_inbox',
];

export interface KnownContractMatch {
  address: string;
  chainIds?: number[];
  name: string;
  role?: KnownContractRole;
  verifiedSource?: string;
  note: string;
  symbol?: string;
  decimals?: number;
}

const maliciousDomainMap = new Map<string, MaliciousDomainMatch>(
  reputationData.maliciousDomains.map((entry) => [entry.domain.toLowerCase(), entry]),
);

const communityDomainSet = new Set<string>(
  (communityDomainsData.domains ?? []).map((d) => d.toLowerCase()),
);

const maliciousAddressMap = new Map<string, MaliciousAddressMatch>(
  reputationData.maliciousAddresses.map((entry) => [entry.address.toLowerCase(), entry]),
);

const knownContractsByAddress = new Map<string, KnownContractMatch[]>();
for (const entry of reputationData.knownContracts as KnownContractMatch[]) {
  const key = entry.address.toLowerCase();
  const list = knownContractsByAddress.get(key) ?? [];
  list.push(entry);
  knownContractsByAddress.set(key, list);
}

export function getReputationVersion(): string {
  return `${reputationData.version}+${communityDomainsData.source}@${communityDomainsData.count}`;
}

export function getCommunityFeedMetadata() {
  return {
    source: communityDomainsData.source,
    license: communityDomainsData.license,
    repository: communityDomainsData.repository,
    count: communityDomainsData.count,
    updatedAt: communityDomainsData.updatedAt,
    sha256: communityDomainsData.sha256,
  };
}

export function extractHostname(originOrUrl: string): string | null {
  try {
    return new URL(originOrUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function checkMaliciousDomain(originOrUrl: string): MaliciousDomainMatch | null {
  const hostname = extractHostname(originOrUrl);
  if (!hostname) return null;

  // 1. Check curated local domain rules (exact + parent domain suffix)
  const exact = maliciousDomainMap.get(hostname);
  if (exact) return exact;

  for (const [domain, entry] of maliciousDomainMap.entries()) {
    if (hostname.endsWith(`.${domain}`)) {
      return entry;
    }
  }

  // 2. O(k) parent-label lookup against offline community phishing snapshot (MetaMask eth-phishing-detect)
  const labels = hostname.split('.');
  for (let i = 0; i < labels.length - 1; i += 1) {
    const candidate = labels.slice(i).join('.');
    if (communityDomainSet.has(candidate)) {
      return {
        domain: candidate,
        label: `Community Phishing Blocklist (${communityDomainsData.source})`,
        reason: `Listed in offline ${communityDomainsData.source} snapshot (${communityDomainsData.license}).`,
        feedSource: communityDomainsData.source,
      };
    }
  }

  return null;
}

export function checkMaliciousAddress(address?: string): MaliciousAddressMatch | null {
  if (!address) return null;
  return maliciousAddressMap.get(address.toLowerCase()) ?? null;
}

/**
 * Looks up a known contract strictly scoped to `chainId` when provided.
 * Prevents Mainnet-only token/router labels from falsely matching on testnets or L2s.
 */
export function lookupKnownContract(
  address?: string,
  chainId?: number,
): KnownContractMatch | null {
  if (!address) return null;
  const entries = knownContractsByAddress.get(address.toLowerCase());
  if (!entries || entries.length === 0) return null;

  if (chainId !== undefined && Number.isFinite(chainId)) {
    return (
      entries.find((e) => !e.chainIds || e.chainIds.includes(chainId)) ?? null
    );
  }

  // When chainId is unknown, only match deterministic multi-chain singletons
  return (
    entries.find((e) => !e.chainIds || e.chainIds.length > 1) ?? null
  );
}

/**
 * Verifies whether `address` matches an independently verified, chain-scoped contract
 * carrying one of the expected protocol spender roles (excluding plain tokens, NFTs, and generic multicalls).
 */
export function isRecognizedProtocolSpender(
  address?: string,
  chainId?: number,
  allowedRoles: readonly KnownContractRole[] = RECOGNIZED_DEFI_SPENDER_ROLES,
): KnownContractMatch | null {
  if (!address || chainId === undefined || !Number.isFinite(chainId)) {
    return null;
  }
  const match = lookupKnownContract(address, chainId);
  if (!match || !match.role || !match.verifiedSource) {
    return null;
  }
  if (!match.chainIds || !match.chainIds.includes(chainId)) {
    return null;
  }
  return allowedRoles.includes(match.role) ? match : null;
}

/**
 * Detects when an address matches a known contract on a DIFFERENT chain than `chainId`
 * (e.g., Mainnet USDC 0xA0b8...eB48 referenced inside a Sepolia Permit2 request).
 */
export function lookupWrongChainContract(
  address?: string,
  chainId?: number,
): KnownContractMatch | null {
  if (!address || chainId === undefined || !Number.isFinite(chainId)) return null;
  const entries = knownContractsByAddress.get(address.toLowerCase());
  if (!entries || entries.length === 0) return null;

  const hasValidMatch = entries.some((e) => !e.chainIds || e.chainIds.includes(chainId));
  if (hasValidMatch) return null;

  return entries[0] ?? null;
}
