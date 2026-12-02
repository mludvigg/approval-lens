#!/usr/bin/env node
/**
 * Generates (or loads existing) 3 disposable Sepolia-only test wallets into a local
 * gitignored `.env` file (mode 0600) and checks their live SepoliaETH balances.
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPublicClient, formatEther, http } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { sepolia } from 'viem/chains';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const ENV_PATH = path.join(ROOT, '.env');
const DEFAULT_RPC = 'https://ethereum-sepolia-rpc.publicnode.com';

function parseEnvFile(content) {
  const map = new Map();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    map.set(key, val);
  }
  return map;
}

function isValidPk(val) {
  return typeof val === 'string' && /^0x[0-9a-fA-F]{64}$/.test(val);
}

async function main() {
  const existingText = existsSync(ENV_PATH) ? readFileSync(ENV_PATH, 'utf8') : '';
  const envMap = parseEnvFile(existingText);

  let createdAny = false;
  for (const slot of [1, 2, 3]) {
    const keyName = `AGENT_WALLET_${slot}_PK`;
    if (!isValidPk(envMap.get(keyName))) {
      envMap.set(keyName, generatePrivateKey());
      createdAny = true;
    }
  }

  if (!envMap.has('GEMINI_API_KEY')) envMap.set('GEMINI_API_KEY', '');
  if (!envMap.has('GEMINI_MODEL')) envMap.set('GEMINI_MODEL', 'gemini-3.5-flash-lite');
  if (!envMap.has('SEPOLIA_RPC_URL')) envMap.set('SEPOLIA_RPC_URL', DEFAULT_RPC);

  const lines = [
    '# Approval Lens — Local Disposable Sepolia Agent Configuration (GITIGNORED — NEVER COMMIT)',
    '# Strictly locked to Ethereum Sepolia (chainId 11155111). Never store Mainnet keys here.',
    '',
    `GEMINI_API_KEY=${envMap.get('GEMINI_API_KEY') ?? ''}`,
    `GEMINI_MODEL=${envMap.get('GEMINI_MODEL') || 'gemini-2.5-flash'}`,
    `OPENAI_API_KEY=${envMap.get('OPENAI_API_KEY') ?? ''}`,
    `OPENAI_MODEL=${envMap.get('OPENAI_MODEL') || 'gpt-4o-mini'}`,
    `SEPOLIA_RPC_URL=${envMap.get('SEPOLIA_RPC_URL') || DEFAULT_RPC}`,
    '',
    `AGENT_WALLET_1_PK=${envMap.get('AGENT_WALLET_1_PK')}`,
    `AGENT_WALLET_2_PK=${envMap.get('AGENT_WALLET_2_PK')}`,
    `AGENT_WALLET_3_PK=${envMap.get('AGENT_WALLET_3_PK')}`,
    '',
  ];

  writeFileSync(ENV_PATH, lines.join('\n'), { encoding: 'utf8', mode: 0o600 });

  const personas = [
    { slot: 1, label: 'Persona 1 — Lucas (Eager Airdrop Hunter)' },
    { slot: 2, label: 'Persona 2 — Sofia (Everyday DeFi User)' },
    { slot: 3, label: 'Persona 3 — Mateo (Cautious Non-Coder)' },
  ];

  const rpcUrl = envMap.get('SEPOLIA_RPC_URL') || DEFAULT_RPC;
  const client = createPublicClient({
    chain: sepolia,
    transport: http(rpcUrl, { timeout: 8_000 }),
  });

  console.log(
    createdAny
      ? '✓ Generated 3 fresh disposable Sepolia-only wallets in .env (permissions 0600, gitignored)\n'
      : '✓ Loaded existing disposable Sepolia-only wallets from .env\n',
  );

  for (const p of personas) {
    const pk = envMap.get(`AGENT_WALLET_${p.slot}_PK`);
    const account = privateKeyToAccount(pk);
    let balStr = '(RPC unreachable)';
    try {
      const bal = await client.getBalance({ address: account.address });
      balStr = `${formatEther(bal)} SepoliaETH`;
    } catch {
      // Non-fatal if offline
    }
    console.log(`  [${p.label}]`);
    console.log(`    Address: ${account.address}`);
    console.log(`    Balance: ${balStr}\n`);
  }

  console.log('Next steps to run live:');
  console.log('  1. Paste your free GEMINI_API_KEY into .env (from https://aistudio.google.com/apikey)');
  console.log('  2. Optional for live on-chain tx hashes: send ~0.002–0.005 SepoliaETH to each address above');
  console.log('  3. Run `npm run agents:run` (or `npm run agents:dry-run` with 0 SepoliaETH)');
}

main().catch((err) => {
  console.error('[agents:wallets] Error:', err);
  process.exit(1);
});
