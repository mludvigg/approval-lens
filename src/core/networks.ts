export type NetworkTier = 'primary' | 'l2' | 'testnet';

export interface SupportedNetworkInfo {
  chainId: number;
  chainIdHex: string;
  name: string;
  shortName: string;
  nativeSymbol: string;
  nativeDecimals: number;
  tier: NetworkTier;
  publicRpcUrl: string;
  sourcifySupported: boolean;
  explorerBaseUrl: string;
}

export const SUPPORTED_NETWORKS: ReadonlyArray<SupportedNetworkInfo> = [
  {
    chainId: 1,
    chainIdHex: '0x1',
    name: 'Ethereum Mainnet',
    shortName: 'Ethereum',
    nativeSymbol: 'ETH',
    nativeDecimals: 18,
    tier: 'primary',
    publicRpcUrl: 'https://ethereum-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://etherscan.io',
  },
  {
    chainId: 8453,
    chainIdHex: '0x2105',
    name: 'Base',
    shortName: 'Base',
    nativeSymbol: 'ETH',
    nativeDecimals: 18,
    tier: 'l2',
    publicRpcUrl: 'https://base-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://basescan.org',
  },
  {
    chainId: 42161,
    chainIdHex: '0xa4b1',
    name: 'Arbitrum One',
    shortName: 'Arbitrum',
    nativeSymbol: 'ETH',
    nativeDecimals: 18,
    tier: 'l2',
    publicRpcUrl: 'https://arbitrum-one-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://arbiscan.io',
  },
  {
    chainId: 10,
    chainIdHex: '0xa',
    name: 'OP Mainnet',
    shortName: 'Optimism',
    nativeSymbol: 'ETH',
    nativeDecimals: 18,
    tier: 'l2',
    publicRpcUrl: 'https://optimism-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://optimistic.etherscan.io',
  },
  {
    chainId: 137,
    chainIdHex: '0x89',
    name: 'Polygon PoS',
    shortName: 'Polygon',
    nativeSymbol: 'POL',
    nativeDecimals: 18,
    tier: 'l2',
    publicRpcUrl: 'https://polygon-bor-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://polygonscan.com',
  },
  {
    chainId: 11155111,
    chainIdHex: '0xaa36a7',
    name: 'Sepolia Testnet',
    shortName: 'Sepolia',
    nativeSymbol: 'ETH',
    nativeDecimals: 18,
    tier: 'testnet',
    publicRpcUrl: 'https://ethereum-sepolia-rpc.publicnode.com',
    sourcifySupported: true,
    explorerBaseUrl: 'https://sepolia.etherscan.io',
  },
];

const NETWORK_BY_ID = new Map<number, SupportedNetworkInfo>(
  SUPPORTED_NETWORKS.map((net) => [net.chainId, net]),
);

const ADDITIONAL_DISPLAY_NAMES: Record<number, string> = {
  56: 'BNB Chain',
  100: 'Gnosis Chain',
  43114: 'Avalanche C-Chain',
  59144: 'Linea',
  534352: 'Scroll',
  324: 'zkSync Era',
  84532: 'Base Sepolia',
  17000: 'Holesky',
};

export function parseChainIdNumber(chainIdHex?: string, chainIdNum?: number): number | undefined {
  if (typeof chainIdNum === 'number' && Number.isInteger(chainIdNum) && chainIdNum >= 0) {
    return chainIdNum;
  }
  if (!chainIdHex || typeof chainIdHex !== 'string') return undefined;
  const trimmed = chainIdHex.trim();
  const parsed =
    trimmed.startsWith('0x') || trimmed.startsWith('0X')
      ? Number.parseInt(trimmed, 16)
      : Number.parseInt(trimmed, 10);
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

export function getSupportedNetwork(chainId?: number): SupportedNetworkInfo | undefined {
  if (chainId === undefined || !Number.isFinite(chainId)) return undefined;
  return NETWORK_BY_ID.get(chainId);
}

export function isSupportedNetwork(chainId?: number): boolean {
  return getSupportedNetwork(chainId) !== undefined;
}

export function getDefaultPublicRpcUrl(chainId?: number): string | undefined {
  return getSupportedNetwork(chainId)?.publicRpcUrl;
}

export function getNativeCurrencySymbol(chainId?: number): string {
  if (chainId === 56) return 'BNB';
  if (chainId === 43114) return 'AVAX';
  if (chainId === 100) return 'xDAI';
  return getSupportedNetwork(chainId)?.nativeSymbol ?? 'ETH';
}

export function formatNetworkDisplayName(chainIdHex?: string, chainIdNum?: number): string {
  const cid = parseChainIdNumber(chainIdHex, chainIdNum);
  if (cid === undefined) return 'EVM Network';
  const known = NETWORK_BY_ID.get(cid);
  if (known) return known.shortName;
  return ADDITIONAL_DISPLAY_NAMES[cid] ?? `Chain ${cid}`;
}
