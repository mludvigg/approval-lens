// Controlled Test 10. Fresh empty wallet, project lab only, no key import, no traces.
// Only Connect / network setup may be accepted in MetaMask. Transactions are cancelled.
import { chromium } from '@playwright/test';
import { createPublicClient, http } from 'viem';
import { sepolia } from 'viem/chains';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startLocalTestLabServer, waitForApprovalLensReviewPage, inspectMetaMaskPendingApproval,
  approvePendingMetaMaskRequest, clickReviewDecisionSafely, sha256File, sleep } from './validate-real-metamask.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const client = createPublicClient({ chain: sepolia, transport: http('https://ethereum-sepolia-rpc.publicnode.com',
  { timeout: 10000, retryCount: 1 }) });
const requireCheck = (ok, message) => { if (!ok) throw Error(message); };
const zip = join(root, 'release-mainnet/approval-lens-v0.6.0-rc.1-mainnet.zip');
const mmZip = join(root, '.cache/metamask-13.60.0.zip');
const hash = sha256File(zip);
requireCheck(readFileSync(join(root, 'release-mainnet/SHA256SUMS.txt'), 'utf8').startsWith(hash + '  '), 'RC checksum mismatch');
requireCheck(sha256File(mmZip) === 'd05f308e6181f7d3a13802edadb25d2e7de312ad68c39f061afa9abec1de9c58', 'Unexpected MetaMask archive');
requireCheck(await client.getChainId() === 11155111, 'Sepolia RPC required');
const temp = mkdtempSync(join(tmpdir(), 'approval-lens-cancel-'));
const lab = await startLocalTestLabServer();
let context;
try {
  const mm = join(temp, 'metamask'), lens = join(temp, 'candidate');
  execFileSync('unzip', ['-q', mmZip, '-d', mm]);
  execFileSync('unzip', ['-q', zip, '-d', lens]);
  requireCheck(JSON.parse(readFileSync(join(lens,'manifest.json'))).name === 'Approval Lens — Mainnet RC', 'Wrong candidate');
  const extensions = [mm, lens].join(',');
  context = await chromium.launchPersistentContext(join(temp, 'profile'), {
    channel: 'chromium', headless: true, locale: 'en-US',
    args: ['--disable-extensions-except=' + extensions, '--load-extension=' + extensions],
  });
  context.setDefaultTimeout(16000);
  console.log('RC', hash, 'MetaMask 13.60.0, temporary profile, Sepolia RPC 11155111');
  const workerId = async file => {
    const match = w => w.url().endsWith('/' + file);
    return new URL((context.serviceWorkers().find(match) ?? await context.waitForEvent('serviceworker', {predicate: match})).url()).host;
  };
  const mmId = await workerId('service-worker.js'), alId = await workerId('background.js');
  const home = context.pages().find(p => p.url().includes(mmId + '/home.html')) ??
    await context.waitForEvent('page', {predicate: p => p.url().includes(mmId + '/home.html')});
  const click = id => home.getByTestId(id).click();
  await click('onboarding-create-wallet');
  await click('onboarding-create-with-srp-button');
  const password = randomBytes(24).toString('hex');
  await home.getByTestId('create-password-new-input').fill(password);
  await home.getByTestId('create-password-confirm-input').fill(password);
  for (const id of ['create-password-terms','create-password-submit','passkey-maybe-later-button',
    'recovery-phrase-remind-later']) await click(id);
  const metrics = home.getByTestId('metametrics-checkbox');
  await metrics.waitFor();
  const consent = home.getByRole('checkbox').first();
  requireCheck(await consent.count() === 1, 'Check telemetry opt-out state');
  if (await consent.isChecked()) await metrics.click();
  requireCheck(!(await consent.isChecked()),'Metrics still enabled');
  await click('metametrics-i-agree');
  await click('onboarding-complete-done');
  console.log('Ephemeral wallet created locally. No account imports.');
  const popup = await context.newPage();
  await popup.goto('chrome-extension://' + alId + '/popup.html');
  await popup.getByRole('checkbox').check();
  await popup.getByRole('button', {name:'Continue',exact:true}).click();
  await popup.locator('.protection-title').waitFor();
  await popup.close();
  const dapp = await context.newPage();
  await dapp.goto(lab.url);
  const labOrigin = new URL(lab.url).origin;
  requireCheck(new URL(dapp.url()).origin === labOrigin && labOrigin.startsWith('http://127.0.0.1:'), 'Wrong test lab');
  const mmOption = dapp.locator('#walletSelect option').filter({hasText:/MetaMask.*6963/i});
  const id = await mmOption.getAttribute('value');
  requireCheck(id && id !== 'default','No EIP-6963 MetaMask');
  await dapp.selectOption('#walletSelect', id);
  await dapp.click('#connectBtn');
  await sleep(1200);
  await approvePendingMetaMaskRequest(context, mmId, 'eth_requestAccounts');
  const status = dapp.locator('#accountStatus').filter({hasText: /^0x[0-9a-f]{40}$/i});
  const account = (await status.innerText()).toLowerCase();
  const change = dapp.evaluate(() => activeProvider.request({method:'wallet_switchEthereumChain',params:[{chainId:'0xaa36a7'}]}));
  if (!await Promise.race([change.then(() => true), sleep(2400).then(() => false)])) {
    await approvePendingMetaMaskRequest(context, mmId, 'wallet_switchEthereumChain', {rpcPromise:change});
  }
  await change;
  const verifyContext = async () => {
    const valid = await dapp.evaluate(async ({account, labOrigin}) => {
      const accounts = await activeProvider.request({method:'eth_accounts'});
      return location.origin === labOrigin && activeProvider.isMetaMask &&
        accounts.length === 1 && accounts[0].toLowerCase() === account &&
        await activeProvider.request({method:'eth_chainId'}) === '0xaa36a7';
    }, {account, labOrigin});
    requireCheck(valid && await client.getChainId() === 11155111, 'Account, origin or chain mismatch');
  };
  const nonce = () => client.getTransactionCount({address:account, blockTag:'pending'});
  await verifyContext();
  requireCheck(await client.getBalance({address:account}) === 0n && await nonce() === 0, 'Expected empty unused wallet');
  console.log('Verified loopback lab, single fresh account, balance 0, nonce 0, MetaMask 0xaa36a7');
  const notifications = [];
  context.on('page', p => { p.on('framenavigated', frame => {
    if (frame.url().startsWith('chrome-extension://' + mmId + '/notification.html')) notifications.push(1);
  }); });
  const idle = async () => {
    const state = await inspectMetaMaskPendingApproval(context,mmId);
    requireCheck(!state.hasPendingApproval && ['notification_window_auto_closed','rendered_idle_wallet_home'].includes(state.reason), 'Wallet idle state not verified: ' + state.reason);
    console.log('Wallet probe',state.reason);
  };
  const prior = new Set(context.pages());
  await dapp.getByRole('button',{name:'Trigger NFT setApprovalForAll'}).click();
  const blocked = await waitForApprovalLensReviewPage(context,alId,prior);
  await blocked.locator('.decision-card').waitFor();
  requireCheck(await blocked.getByRole('button',{name:'Proceed to wallet'}).isDisabled(), 'Missing critical lock');
  await clickReviewDecisionSafely(blocked,/Block request/i);
  await dapp.locator('#log').filter({hasText:'[nftApproveAll] Rejected (4001)'}).waitFor();
  await sleep(900);
  requireCheck(notifications.length === 0 && await nonce() === 0,'Unexpected wallet notification or nonce change');
  await idle();
  console.log('BLOCK: Test Lab NFT fixture, locked, 4001, zero wallet popups, pending nonce 0');
  await verifyContext();
  const existing = new Set(context.pages());
  const outcome = dapp.evaluate(async from => {
    try {
      await activeProvider.request({method:'eth_sendTransaction',params:[{from,to:from,value:'0x9184e72a000'}]});
      return 'unexpected success';
    } catch (e) { return e.code; }
  },account).catch(() => 'interrupted');
  const review = await waitForApprovalLensReviewPage(context,alId,existing);
  await review.locator('.decision-card').waitFor();
  requireCheck((await review.locator('.amount-badge').innerText()).includes('0.00001 ETH'),'Unexpected amount');
  await idle();
  await verifyContext();
  await clickReviewDecisionSafely(review,/Proceed to wallet/i);
  await sleep(2000);
  const pending = await inspectMetaMaskPendingApproval(context,mmId,{keepOpenIfPending:true,settleMs:4000});
  requireCheck(pending.hasPendingApproval, 'Real wallet confirmation not observed: ' + pending.reason);
  const wallet = pending.page;
  const text = await wallet.locator('body').innerText();
  const matches = /\b0[.,]00001\s+SepoliaETH\b/i.test(text) &&
    text.includes(new URL(labOrigin).host) && (text.match(/Account 1\b/gi) ?? []).length === 2;
  console.log('Wallet shows loopback host, self-transfer and 0.00001 SepoliaETH:', matches);
  await wallet.getByRole('button',{name:/^(Cancel|Cancelar|Reject|Rejeitar|Rechazar)$/i}).first().click();
  requireCheck(await Promise.race([outcome,sleep(12000).then(()=>false)]) === 4001,'Wallet did not reject');
  await idle();
  requireCheck(await nonce() === 0 && await client.getBalance({address:account}) === 0n,'State changed');
  requireCheck(matches, 'Wallet amount, origin or account not confirmed');
  console.log('PROCEED: self-transfer shown in MetaMask, cancelled 4001, pending nonce 0, balance 0');
} finally {
  await context?.close().catch(()=>{});
  await lab.close();
  rmSync(temp,{recursive:true,force:true});
}
