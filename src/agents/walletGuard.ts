import {
  createPublicClient,
  createWalletClient,
  formatEther,
  http,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';

export const SEPOLIA_CHAIN_ID = 11155111;
export const DEFAULT_SEPOLIA_RPC = 'https://ethereum-sepolia-rpc.publicnode.com';

export interface DisposableAgentWallet {
  slot: 1 | 2 | 3;
  personaId: string;
  address: Address;
  privateKey: Hex;
  ephemeralInMemory: boolean;
}

/**
 * Hard safety lock: physically refuses to sign or broadcast on Ethereum Mainnet (1)
 * or any network other than Sepolia (11155111).
 */
export function assertSepoliaOnly(chainId: number | bigint, context = 'Agent execution'): void {
  const numeric = Number(chainId);
  if (numeric !== SEPOLIA_CHAIN_ID) {
    throw new Error(
      `[SAFETY LOCK] ${context} refused chainId ${numeric}. Autonomous test agents are strictly restricted to Ethereum Sepolia (${SEPOLIA_CHAIN_ID}) — Mainnet (1) is forbidden.`,
    );
  }
}

export function isValidPrivateKey(pk?: string): pk is Hex {
  return typeof pk === 'string' && /^0x[0-9a-fA-F]{64}$/.test(pk.trim());
}

export function loadOrCreatePersonaWallets(
  env: Record<string, string | undefined>,
  personaIds: [string, string, string],
): DisposableAgentWallet[] {
  const keys = [env.AGENT_WALLET_1_PK, env.AGENT_WALLET_2_PK, env.AGENT_WALLET_3_PK];

  return ([0, 1, 2] as const).map((idx) => {
    const raw = keys[idx]?.trim();
    const hasConfigured = isValidPrivateKey(raw);
    const pk: Hex = hasConfigured ? raw : generatePrivateKey();
    const account = privateKeyToAccount(pk);
    return {
      slot: (idx + 1) as 1 | 2 | 3,
      personaId: personaIds[idx],
      address: account.address,
      privateKey: pk,
      ephemeralInMemory: !hasConfigured,
    };
  });
}

export async function getSepoliaBalanceEth(
  address: Address,
  rpcUrl = DEFAULT_SEPOLIA_RPC,
): Promise<{ wei: bigint; ethFormatted: string }> {
  const publicClient = createPublicClient({
    chain: sepolia,
    transport: http(rpcUrl, { timeout: 8_000 }),
  });
  const remoteChainId = await publicClient.getChainId();
  assertSepoliaOnly(remoteChainId, 'RPC balance check');

  const wei = await publicClient.getBalance({ address });
  return { wei, ethFormatted: formatEther(wei) };
}

export interface SafeBroadcastParams {
  privateKey: Hex;
  to: Address;
  data?: Hex;
  valueWei?: bigint;
  rpcUrl?: string;
}

export interface BroadcastOutcome {
  broadcasted: boolean;
  txHash?: Hex;
  explorerUrl?: string;
  skippedReason?: string;
}

const localNonceTracker = new Map<string, number>();

/**
 * Broadcasts an agent-approved SAFE transaction onto live Sepolia testnet ONLY when:
 *   1. Remote RPC confirms chainId === 11155111 (Sepolia).
 *   2. Wallet has enough SepoliaETH to cover gas + value.
 * Tracks sequential nonces per sender address to avoid load-balanced public RPC nonce collisions.
 */
export async function broadcastSafeSepoliaTransaction(
  params: SafeBroadcastParams,
): Promise<BroadcastOutcome> {
  const rpcUrl = params.rpcUrl || DEFAULT_SEPOLIA_RPC;
  const account = privateKeyToAccount(params.privateKey);
  const addrKey = account.address.toLowerCase();

  const publicClient = createPublicClient({
    chain: sepolia,
    transport: http(rpcUrl, { timeout: 10_000 }),
  });

  const remoteChainId = await publicClient.getChainId();
  assertSepoliaOnly(remoteChainId, 'Live transaction broadcast');

  const balance = await publicClient.getBalance({ address: account.address });
  const requiredFloor = (params.valueWei ?? 0n) + 50_000_000_000_000n; // ~0.00005 SepoliaETH gas buffer

  if (balance < requiredFloor) {
    return {
      broadcasted: false,
      skippedReason: `Insufficient SepoliaETH (${formatEther(balance)} ETH < ~0.00005 ETH gas floor)`,
    };
  }

  const networkNonce = await publicClient.getTransactionCount({
    address: account.address,
    blockTag: 'pending',
  });
  const tracked = localNonceTracker.get(addrKey) ?? networkNonce;
  const nonceToUse = Math.max(networkNonce, tracked);

  const walletClient = createWalletClient({
    account,
    chain: sepolia,
    transport: http(rpcUrl, { timeout: 10_000 }),
  });

  const txHash = await walletClient.sendTransaction({
    account,
    chain: sepolia,
    to: params.to,
    data: params.data ?? '0x',
    value: params.valueWei ?? 0n,
    nonce: nonceToUse,
  });

  localNonceTracker.set(addrKey, nonceToUse + 1);

  return {
    broadcasted: true,
    txHash,
    explorerUrl: `https://sepolia.etherscan.io/tx/${txHash}`,
  };
}
