import type { SanitizedReport } from '../report';
import type { DecodedAction as Action, Locale } from '../types';
import { formatNetworkDisplayName, getSupportedNetwork, parseChainIdNumber } from '../networks';
import type { Illustration } from './art';
import { translator } from './messages';

export function flatten(action: Action): Action[] {
  return [action, ...(action.subActions ?? []).flatMap(flatten)];
}

export const batchTransfer = (a: Action) =>
  a.kind === 'PERMIT2_TRANSFER_FROM' && a.functionName?.includes('PermitBatchTransferFrom');
export const revoked = (a: Action) =>
  (['ERC20_APPROVE','EIP2612_PERMIT'].includes(a.kind) && (a.amountRaw === '0' || a.approved === false)) ||
  (a.kind === 'NFT_SET_APPROVAL_FOR_ALL' && a.approved === false);
export const allowance = (a: Action) =>
  ['EIP2612_PERMIT', 'ERC20_APPROVE', 'PERMIT2_SINGLE'].includes(a.kind);
export const swap = (a: Action) => a.kind === 'PROTOCOL_CALL' &&
  /swap|exactInput|exactOutput/i.test(a.functionName ?? '');
export function exactOut(a: Action):boolean {
  if (/EXACT_OUT|exactOutput/.test(a.functionName ?? '')) return true;
  if (!a.functionName?.startsWith('UniversalRouter.execute') || a.minOutputRaw===undefined) return false;
  const legs = flatten(a).slice(1);
  return !legs.some(x=>x.functionName==='UNWRAP_WETH') &&
    legs.some(x=>/EXACT_OUT/.test(x.functionName??''));
}

function category(a: Action): [string, Illustration] {
  if (a.orderDetails) return ['ethFlow','swap'];
  if (revoked(a)) return ['revoke', 'revoke'];
  if (a.bridgeDetails || /^(Bridge|ArbitrumInbox)\./.test(a.functionName ?? '')) return ['bridge', 'bridge'];
  if (a.functionName === 'stETH.submit(address)') return ['stake', 'stake'];
  if (a.kind === 'PROTOCOL_CALL' && /\.(supply|depositETH|borrow|repay|withdraw)\b/.test(a.functionName ?? '')) return ['lend', 'lending'];
  if (swap(a)) return ['swap', 'swap'];
  if (a.kind === 'MULTICALL' || a.kind === 'PERMIT2_BATCH' || batchTransfer(a)) return [a.kind, 'batch'];
  if (allowance(a) || a.allowanceScope) return [a.kind, 'permission'];
  if (a.kind.startsWith('NFT_') || ['SEAPORT_ORDER','BLUR_ORDER'].includes(a.kind)) return [a.kind,'nft'];
  if (a.kind.includes('TRANSFER')) return [a.kind,'transfer'];
  if (['UNKNOWN_CALLDATA','TYPED_DATA_GENERIC'].includes(a.kind)) return [a.kind,'unknown'];
  if (a.kind.includes('SIGN') || a.kind.includes('AUTHORIZATION')) return [a.kind,'signature'];
  return [a.kind, 'code'];
}

export function reportModel(report: Pick<SanitizedReport,'decoded'|'onChain'|'chainIdHex'|'findings'|'verdict'>, locale: Locale) {
  const t = translator(locale);
  const { decoded: root, onChain, findings } = report;
  const actions = flatten(root);
  const chain = report.chainIdHex ? parseChainIdNumber(report.chainIdHex) : onChain.chainId;
  const network = chain === undefined ? t('unknown') : formatNetworkDisplayName(undefined, chain);
  const native = getSupportedNetwork(chain)?.nativeSymbol;
  const known = findings.filter(f => f.id === 'KNOWN_CONTRACT_LABEL').map(f => f.details);
  function metadata(address?: string) {
    if (!address) return;
    return known.find(d => typeof d?.address === 'string' && d.address.toLowerCase() === address.toLowerCase());
  }
  function name(address?: string) {
    if (!address) return t('unknown');
    const label = metadata(address)?.name;
    return typeof label === 'string' ? label.split(' (')[0] : address;
  }

  // Never convert token quantities through Number. A missing decimal scale stays raw.
  function quantity(raw?: string, token?: string, isNative = false, unlimited = false) {
    const meta = metadata(token);
    const direct = chain === onChain.chainId && token && root.tokenAddress?.toLowerCase() === token.toLowerCase() && !root.subActions?.length;
    const decimals = isNative ? 18 : meta?.decimals ?? (direct ? onChain.tokenDecimals : undefined);
    const symbol = isNative ? native : meta?.symbol ?? (direct ? onChain.tokenSymbol : undefined);
    const unit = typeof symbol === 'string' ? symbol : '';
    if (unlimited && locale==='pt-BR' && unit) return { value: unit+' sem limite', unit:'' };
    if (unlimited) return { value: t('unlimited'), unit };
    if (!raw || !/^\d+$/.test(raw)) return { value: t('unknown'), unit };
    if (typeof decimals !== 'number' || !Number.isInteger(decimals) || decimals < 0 || decimals > 255) {
      return { value: raw, unit: t('raw') };
    }
    const digits = raw.padStart(decimals + 1, '0');
    const whole = digits.slice(0, digits.length - decimals);
    const fraction = digits.slice(whole.length).replace(/0+$/, '');
    const number = BigInt(whole).toLocaleString(locale);
    const value = fraction ? number + (locale === 'en' ? '.' : ',') + fraction : number;
    return { value, unit: unit || t('unknown') };
  }

  function amount(a: Action) {
    if (a.kind === 'NFT_TRANSFER') return {value:a.amountRaw ?? t('unknown'),unit:''};
    const isNative = a.kind === 'NATIVE_TRANSFER' || a.inputIsNative === true;
    return quantity(a.amountRaw ?? (isNative ? a.nativeValueRaw : undefined),
      a.tokenAddress, isNative, !!a.isUnlimited && !batchTransfer(a));
  }
  function date(raw?: string, timeOnly = false) {
    if (!raw) return t('unknown');
    if (raw === String((1n<<256n)-1n)) return t('noExpiryDate');
    if (/^\d+$/.test(raw) && BigInt(raw) > 8640000000000n) return t('noData');
    const d = /^\d+$/.test(raw) ? new Date(Number(raw) * 1000) : new Date(raw);
    if (!Number.isFinite(d.getTime())) return t('unknown');
    const time = d.toISOString().slice(11, timeOnly ? 23 : 19);
    if (timeOnly) return time;
    return d.toLocaleDateString(locale, { day: '2-digit', month: '2-digit', year: 'numeric', timeZone:'UTC' }) +
      (locale === 'pt-BR' ? ' às ' : ' · ') + time + ' UTC';
  }
  function expiry(raw?: string) {
    if (raw === '0') return t('execution');
    return date(raw);
  }

  const bridge = actions.find(a => category(a)[0] === 'bridge');
  const trades = actions.filter(swap);
  const trade = root.functionName?.startsWith('UniversalRouter.execute') && trades.length
    ? { ...root, functionName: exactOut(root)?'swap_EXACT_OUT':'swap' } : trades.length === 1 ? trades[0] : undefined;
  const focus = root.kind === 'PROTOCOL_CALL' ? bridge ?? trade ?? root : root;
  const [title, art] = category(focus);
  const icon: Illustration = report.verdict === 'KNOWN_MALICIOUS' ? 'danger' :
    art === 'permission' && quantity(root.amountRaw,root.tokenAddress).unit === 'USDC' ? 'usdc' : art;
  const children = actions.slice(1);
  const unknownBatch = actions.some(a => (batchTransfer(a) && (!a.subActions?.length || a.isPartialDecode)) ||
    (a.kind === 'PERMIT2_BATCH' && (!a.subActions?.length ||
      Number(a.summary.match(/(\d+) token\(s\)/)?.[1] ?? 0) > a.subActions.length)));
  const bound = onChain.rpcEnabled && chain !== undefined && onChain.chainId === chain &&
    !!root.owner && !!root.tokenAddress && !!root.spender &&
    root.owner.toLowerCase() === onChain.allowanceOwner?.toLowerCase() &&
    root.tokenAddress.toLowerCase() === onChain.allowanceToken?.toLowerCase() &&
    root.spender.toLowerCase() === onChain.allowanceSpender?.toLowerCase();
  const currentRaw = bound ? onChain.currentAllowanceRaw : undefined;
  return { t, locale, actions, children, focus, currentRaw, title: t(title), icon, unknownBatch, bridge,
    network, chain, amount, quantity, date, expiry, name, category };
}
export type Model = ReturnType<typeof reportModel>;
