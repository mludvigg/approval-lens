import {
  decodeFunctionResult,
  encodeFunctionData,
  parseAbi,
  type Address,
  type Hex,
} from 'viem';
import { getDefaultPublicRpcUrl } from './networks';
import type { NetworkLogEntry, OnChainContext } from './types';

// EIP-1967 logic implementation slot: bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)
const EIP1967_IMPL_SLOT =
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

// EIP-1967 beacon slot: bytes32(uint256(keccak256('eip1967.proxy.beacon')) - 1)
const EIP1967_BEACON_SLOT =
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';

// Legacy OpenZeppelin / ZeppelinOS proxy slot (used by Circle Mainnet USDC FiatTokenProxy):
// keccak256('org.zeppelinos.proxy.implementation')
const OZ_LEGACY_IMPL_SLOT =
  '0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3';

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

const BEACON_ABI = parseAbi(['function implementation() view returns (address)']);

export function parseEip1167Implementation(bytecode?: string): string | null {
  if (!bytecode || typeof bytecode !== 'string') return null;
  const match = bytecode
    .trim()
    .match(/^0x363d3d373d3d3d363d73([0-9a-fA-F]{40})5af43d82803e903d91602b57fd5bf3$/i);
  return match ? `0x${match[1].toLowerCase()}` : null;
}

const ERC20_READ_ABI = parseAbi([
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function allowance(address owner, address spender) view returns (uint256)',
]);

export interface RpcEnrichParams {
  rpcEnabled: boolean;
  customRpcUrl?: string;
  chainId?: number;
  tokenAddress?: string;
  targetContract?: string;
  owner?: string;
  spender?: string;
  fetchImpl?: typeof fetch;
}

const MAX_EXTERNAL_RESPONSE_CHARS = 524_288; // 512 KB hard cap against oversized external responses
const UNSAFE_TEXT_CHARS_RE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g;

export function sanitizeExternalText(raw: string, maxLen = 64): string {
  return raw.replace(UNSAFE_TEXT_CHARS_RE, '').trim().slice(0, maxLen);
}

function isReservedOrPrivateIpv4(host: string): boolean {
  const m = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if ([a, b, c, d].some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC-1918
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata (IMDS)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC-1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC-1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isReservedOrPrivateIpv6(bracketedHost: string): boolean {
  if (!bracketedHost.startsWith('[') || !bracketedHost.endsWith(']')) return false;
  const ipv6 = bracketedHost.slice(1, -1).toLowerCase();
  if (
    ipv6 === '::' ||
    ipv6 === '::1' ||
    ipv6 === '0:0:0:0:0:0:0:0' ||
    ipv6 === '0:0:0:0:0:0:0:1'
  ) {
    return true;
  }
  if (ipv6.startsWith('::ffff:')) return true; // IPv4-mapped IPv6 literals
  if (/^fe[89ab][0-9a-f]:/.test(ipv6)) return true; // fe80::/10 link-local
  if (/^f[cd][0-9a-f]{2}:/.test(ipv6)) return true; // fc00::/7 unique local
  return false;
}

export function validateCustomRpcUrl(rawUrl?: string): {
  valid: boolean;
  normalizedUrl: string;
  error?: string;
} {
  const trimmed = (rawUrl ?? '').trim();
  if (!trimmed) {
    return { valid: true, normalizedUrl: '' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL is malformed.',
    };
  }

  if (parsed.protocol !== 'https:') {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL must use HTTPS (https://) to prevent MITM spoofing.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL must not contain embedded credentials.',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.localhost')) {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL cannot target localhost.',
    };
  }

  if (isReservedOrPrivateIpv4(host) || isReservedOrPrivateIpv6(host)) {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL cannot target loopback, link-local, metadata, or private IP ranges.',
    };
  }

  // Reject numeric-only non-IPv4 obfuscations
  if (!host.startsWith('[') && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && /^[0-9x.]+$/i.test(host)) {
    return {
      valid: false,
      normalizedUrl: '',
      error: 'Custom RPC URL hostname is invalid.',
    };
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

function isValidAddress(addr?: string): addr is Address {
  return typeof addr === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addr);
}

async function rpcCall(
  rpcUrl: string,
  method: string,
  params: unknown[],
  purpose: string,
  networkLog: NetworkLogEntry[],
  fetchImpl: typeof fetch,
): Promise<unknown> {
  const timestamp = new Date().toISOString();
  const host = (() => {
    try {
      return new URL(rpcUrl).host;
    } catch {
      return rpcUrl;
    }
  })();

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);

  try {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: controller.signal,
    });
    if (!res.ok) {
      networkLog.push({
        timestamp,
        target: host,
        purpose,
        status: 'error',
        detail: `HTTP ${res.status}`,
      });
      return null;
    }
    const rawBody = await res.text();
    if (rawBody.length > MAX_EXTERNAL_RESPONSE_CHARS) {
      networkLog.push({
        timestamp,
        target: host,
        purpose,
        status: 'error',
        detail: 'Response exceeded 512 KB safety limit',
      });
      return null;
    }
    const parsedJson = JSON.parse(rawBody) as unknown;
    if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
      networkLog.push({
        timestamp,
        target: host,
        purpose,
        status: 'error',
        detail: 'Malformed JSON-RPC response envelope',
      });
      return null;
    }
    const json = parsedJson as { result?: unknown; error?: { message?: string } };
    if (json.error) {
      networkLog.push({
        timestamp,
        target: host,
        purpose,
        status: 'error',
        detail: json.error.message ?? 'RPC error',
      });
      return null;
    }
    if (typeof json.result !== 'string' || !/^0x[0-9a-f]*$/i.test(json.result) ||
        (purpose.startsWith('Read current ERC-20 allowance') && json.result.length !== 66)) {
      networkLog.push({ timestamp, target: host, purpose, status: 'error', detail: 'Invalid RPC result' });
      return null;
    }
    networkLog.push({ timestamp, target: host, purpose, status: 'ok' });
    return json.result ?? null;
  } catch (err) {
    networkLog.push({
      timestamp,
      target: host,
      purpose,
      status: 'error',
      detail: err instanceof Error ? err.message : 'Network error',
    });
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

export async function fetchOnChainContext(
  params: RpcEnrichParams,
): Promise<{ onChain: OnChainContext; networkLog: NetworkLogEntry[] }> {
  const networkLog: NetworkLogEntry[] = [];
  const onChain: OnChainContext = {
    rpcEnabled: params.rpcEnabled,
    chainId: params.chainId,
  };

  if (!params.rpcEnabled) {
    networkLog.push({
      timestamp: new Date().toISOString(),
      target: 'local-only',
      purpose: 'On-chain RPC enrichment disabled by user settings (0 bytes sent externally)',
      status: 'skipped',
    });
    return { onChain, networkLog };
  }

  let rpcUrl: string | null = null;
  if (params.customRpcUrl && params.customRpcUrl.trim()) {
    const validation = validateCustomRpcUrl(params.customRpcUrl);
    if (validation.valid && validation.normalizedUrl) {
      rpcUrl = validation.normalizedUrl;
    } else {
      networkLog.push({
        timestamp: new Date().toISOString(),
        target: 'custom-rpc-rejected',
        purpose: 'Validate custom RPC URL',
        status: 'error',
        detail: validation.error ?? 'Rejected unsafe custom RPC URL',
      });
    }
  }
  const defaultRpc = getDefaultPublicRpcUrl(params.chainId);
  if (!rpcUrl && defaultRpc) {
    rpcUrl = defaultRpc;
  }
  if (!rpcUrl) {
    networkLog.push({
      timestamp: new Date().toISOString(),
      target: 'none',
      purpose: `No RPC endpoint configured for chainId ${params.chainId ?? 'unknown'}`,
      status: 'skipped',
    });
    return { onChain, networkLog };
  }

  const fetchImpl = params.fetchImpl ?? fetch;
  const tasks: Promise<void>[] = [];
  // 1. Token symbol & decimals
  if (isValidAddress(params.tokenAddress)) {
    const token = params.tokenAddress;

    tasks.push(
      (async () => {
        const data = encodeFunctionData({ abi: ERC20_READ_ABI, functionName: 'symbol' });
        const raw = await rpcCall(
          rpcUrl,
          'eth_call',
          [{ to: token, data }, 'latest'],
          'Read ERC-20 token symbol()',
          networkLog,
          fetchImpl,
        );
        if (typeof raw === 'string' && raw.length > 2) {
          try {
            const sym = decodeFunctionResult({
              abi: ERC20_READ_ABI,
              functionName: 'symbol',
              data: raw as Hex,
            });
            if (typeof sym === 'string') {
              const cleanSym = sanitizeExternalText(sym, 24);
              if (cleanSym) {
                onChain.tokenSymbol = cleanSym;
              }
            }
          } catch {
            // Non-standard bytes32 symbol; ignore safely
          }
        }
      })(),
    );

    tasks.push(
      (async () => {
        const data = encodeFunctionData({ abi: ERC20_READ_ABI, functionName: 'decimals' });
        const raw = await rpcCall(
          rpcUrl,
          'eth_call',
          [{ to: token, data }, 'latest'],
          'Read ERC-20 token decimals()',
          networkLog,
          fetchImpl,
        );
        if (typeof raw === 'string' && raw.length > 2) {
          try {
            const dec = decodeFunctionResult({
              abi: ERC20_READ_ABI,
              functionName: 'decimals',
              data: raw as Hex,
            });
            const num = Number(dec);
            if (Number.isInteger(num) && num >= 0 && num <= 36) {
              onChain.tokenDecimals = num;
            }
          } catch {
            // Ignore
          }
        }
      })(),
    );

    // 2. Current allowance (before -> after comparison)
    if (isValidAddress(params.owner) && isValidAddress(params.spender)) {
      const owner = params.owner;
      const spender = params.spender;
      tasks.push(
        (async () => {
          const network = await rpcCall(rpcUrl, 'eth_chainId', [], 'Verify allowance network (eth_chainId)', networkLog, fetchImpl);
          if (typeof network !== 'string' || !/^0x[0-9a-f]+$/i.test(network) ||
              params.chainId === undefined || BigInt(network) !== BigInt(params.chainId)) {
            networkLog.push({ timestamp: new Date().toISOString(), target: 'none', status: 'skipped',
              purpose: 'RPC network unverified. Allowance read skipped.' });
            return;
          }
          const data = encodeFunctionData({
            abi: ERC20_READ_ABI,
            functionName: 'allowance',
            args: [owner, spender],
          });
          const raw = await rpcCall(
            rpcUrl,
            'eth_call',
            [{ to: token, data }, 'latest'],
            'Read current ERC-20 allowance(owner, spender)',
            networkLog,
            fetchImpl,
          );
          if (typeof raw === 'string' && raw.length > 2) {
            try {
              const allowance = decodeFunctionResult({
                abi: ERC20_READ_ABI,
                functionName: 'allowance',
                data: raw as Hex,
              });
              onChain.currentAllowanceRaw = BigInt(allowance).toString();
              onChain.allowanceToken = token;
              onChain.allowanceOwner = owner;
              onChain.allowanceSpender = spender;
            } catch {
              // Ignore
            }
          }
        })(),
      );
    }
  }

  // 3. Check whether spender is a smart contract or an EOA (externally owned account)
  if (isValidAddress(params.spender)) {
    const spender = params.spender;
    tasks.push(
      (async () => {
        const code = await rpcCall(
          rpcUrl,
          'eth_getCode',
          [spender, 'latest'],
          'Check if spender is EOA or smart contract (eth_getCode)',
          networkLog,
          fetchImpl,
        );
        if (typeof code === 'string') {
          const trimmedCode = code.trim();
          if (trimmedCode === '0x') {
            onChain.spenderIsContract = false;
          } else if (/^0x([0-9a-fA-F]{2})+$/.test(trimmedCode)) {
            onChain.spenderIsContract = true;
          }
        }
      })(),
    );
  }

  // 4. Proxy detection on target contract (EIP-1967 impl, EIP-1167 minimal clone, EIP-1967 beacon)
  const proxyTarget = params.targetContract ?? params.tokenAddress;
  if (isValidAddress(proxyTarget)) {
    onChain.proxyTargetAddress = proxyTarget;
    tasks.push(
      (async () => {
        const slotVal = await rpcCall(
          rpcUrl,
          'eth_getStorageAt',
          [proxyTarget, EIP1967_IMPL_SLOT, 'latest'],
          'Check EIP-1967 proxy implementation slot',
          networkLog,
          fetchImpl,
        );
        if (typeof slotVal === 'string' && /^0x[0-9a-fA-F]{64}$/.test(slotVal)) {
          const impl = `0x${slotVal.slice(-40).toLowerCase()}`;
          if (impl !== ZERO_ADDRESS) {
            onChain.targetIsProxy = true;
            onChain.proxyKind = 'EIP1967_IMPL';
            onChain.proxyImplementation = impl;
            return;
          }
        }

        // Check EIP-1167 minimal proxy clone bytecode
        const targetCode = await rpcCall(
          rpcUrl,
          'eth_getCode',
          [proxyTarget, 'latest'],
          'Check target bytecode for EIP-1167 minimal proxy clone',
          networkLog,
          fetchImpl,
        );
        if (typeof targetCode === 'string') {
          const cloneImpl = parseEip1167Implementation(targetCode);
          if (cloneImpl && cloneImpl !== ZERO_ADDRESS) {
            onChain.targetIsProxy = true;
            onChain.proxyKind = 'EIP1167_MINIMAL';
            onChain.proxyImplementation = cloneImpl;
            return;
          }
        }

        // Check EIP-1967 Beacon proxy slot
        const beaconSlotVal = await rpcCall(
          rpcUrl,
          'eth_getStorageAt',
          [proxyTarget, EIP1967_BEACON_SLOT, 'latest'],
          'Check EIP-1967 beacon proxy slot',
          networkLog,
          fetchImpl,
        );
        if (typeof beaconSlotVal === 'string' && /^0x[0-9a-fA-F]{64}$/.test(beaconSlotVal)) {
          const beaconAddr = `0x${beaconSlotVal.slice(-40).toLowerCase()}`;
          if (beaconAddr !== ZERO_ADDRESS) {
            onChain.targetIsProxy = true;
            onChain.proxyKind = 'EIP1967_BEACON';
            onChain.beaconAddress = beaconAddr;

            const implCallData = encodeFunctionData({
              abi: BEACON_ABI,
              functionName: 'implementation',
            });
            const beaconImplRaw = await rpcCall(
              rpcUrl,
              'eth_call',
              [{ to: beaconAddr, data: implCallData }, 'latest'],
              'Resolve implementation() from EIP-1967 beacon contract',
              networkLog,
              fetchImpl,
            );
            if (typeof beaconImplRaw === 'string' && beaconImplRaw.length >= 42) {
              try {
                const decodedImpl = decodeFunctionResult({
                  abi: BEACON_ABI,
                  functionName: 'implementation',
                  data: beaconImplRaw as Hex,
                });
                if (
                  typeof decodedImpl === 'string' &&
                  decodedImpl.toLowerCase() !== ZERO_ADDRESS
                ) {
                  onChain.proxyImplementation = decodedImpl.toLowerCase();
                }
              } catch {
                // Keep beacon detected even if implementation() call fails
              }
            }
            return;
          }
        }

        // Check legacy ZeppelinOS proxy slot (e.g., Circle Mainnet USDC FiatTokenProxy)
        const ozSlotVal = await rpcCall(
          rpcUrl,
          'eth_getStorageAt',
          [proxyTarget, OZ_LEGACY_IMPL_SLOT, 'latest'],
          'Check legacy ZeppelinOS proxy implementation slot',
          networkLog,
          fetchImpl,
        );
        if (typeof ozSlotVal === 'string' && /^0x[0-9a-fA-F]{64}$/.test(ozSlotVal)) {
          const ozImpl = `0x${ozSlotVal.slice(-40).toLowerCase()}`;
          if (ozImpl !== ZERO_ADDRESS) {
            onChain.targetIsProxy = true;
            onChain.proxyKind = 'OZ_LEGACY_PROXY';
            onChain.proxyImplementation = ozImpl;
            return;
          }
        }

        // Check public implementation() getter (e.g., Aragon AppProxyUpgradeable used by Lido stETH)
        if (
          typeof targetCode === 'string' &&
          targetCode !== '0x' &&
          targetCode !== '0x0' &&
          targetCode.length > 2
        ) {
          const implGetterData = encodeFunctionData({
            abi: BEACON_ABI,
            functionName: 'implementation',
          });
          const customImplRaw = await rpcCall(
            rpcUrl,
            'eth_call',
            [{ to: proxyTarget, data: implGetterData }, 'latest'],
            'Check public implementation() proxy getter',
            networkLog,
            fetchImpl,
          );
          if (
            typeof customImplRaw === 'string' &&
            /^0x0{24}[0-9a-fA-F]{40}$/.test(customImplRaw)
          ) {
            const customImpl = `0x${customImplRaw.slice(-40).toLowerCase()}`;
            if (customImpl !== ZERO_ADDRESS) {
              onChain.targetIsProxy = true;
              onChain.proxyKind = 'CUSTOM_IMPL_PROXY';
              onChain.proxyImplementation = customImpl;
              return;
            }
          }
        }

        onChain.targetIsProxy = false;
        onChain.proxyKind = null;
      })(),
    );
  }

  await Promise.all(tasks);
  return { onChain, networkLog };
}
