/// <reference types="vite/client" />
import { actionFacts, auditFacts, tradeFacts, inspectionLimit } from '../inspectionFacts';
import { formatNetworkDisplayName } from '../networks';
import type { SanitizedReport } from '../report';
import type { DecodedAction as Action, Locale, RiskFinding } from '../types';
import { localizeFinding, localizeLimitation, localizeNetworkLogEntry } from '../i18n';
import { countExecutedExternalQueries } from '../abiLookup';
import { icons, illustrate } from './art';
import { escapeHtml } from './escape';
import { allowance, batchTransfer, exactOut, reportModel, revoked, swap, type Model } from './model';
import css from './report.css?raw';

// Dynamic content is text only. No report value is used as CSS, markup, URL or an SVG path.
const e = (text: unknown) => escapeHtml(String(text));
const code = (value: unknown) => `<code>${e(value)}</code>`;
const bold = (value: unknown) => `<b>${e(value)}</b>`;
const short = (value: string) => /^0x[\da-f]{40}$/i.test(value) ? value.slice(0,6) + '…' + value.slice(-4) : value;
type Measure = {value: string; unit?: string};
const words = (q: Measure) => [q.value,q.unit].filter(Boolean).join(' ');
function measure(label: string, q: Measure) {
  const compact = words(q).length > 11 || q.value.length > 6;
  return `<div><span>${e(label)}</span><strong${compact ? ' class="compact"' : ''}>${e(q.value)}${q.unit ? ' <em>' + e(q.unit) + '</em>' : ''}</strong></div>`;
}
function decisionText(r: SanitizedReport, m: Model, locale: Locale) {
  const a = r.decoded;
  const {t} = m;
  if (a.kind === 'EIP2612_PERMIT' && a.spender && a.amountRaw && !revoked(a) && !a.isUnlimited && r.decision === 'BLOCK') {
    const who = bold(m.name(a.spender)), cap = bold(words(m.amount(a)));
    if (locale === 'pt-BR') return `O pedido para autorizar o ${who} a gastar até ${cap} foi bloqueado no Approval Lens.`;
    if (locale === 'es') return `Approval Lens bloqueó la solicitud para autorizar a ${who} a gastar hasta ${cap}.`;
    return `Approval Lens blocked the request to let ${who} spend up to ${cap}.`;
  }
  return t(r.decision === 'ALLOW' ? 'allowed' : r.decision === 'BLOCK' ? 'blocked' : 'undecided');
}

function panel(r: SanitizedReport, m: Model) {
  const {decoded:a, onChain:o} = r;
  const {t, focus, quantity, amount} = m;
  const pair = (left: string, right: string) => left + icons.arrow + right;
  let label = a.recipient ? 'recipient' : 'targetContract';
  let address = a.recipient ?? a.targetContract;
  let main: string;
  if (a.kind === 'MULTICALL' || a.kind === 'PERMIT2_BATCH' || batchTransfer(a)) {
    main = measure(t('items'), {value: a.itemCount!==undefined ? String(a.itemCount) : a.subActions?.length ? String(a.subActions.length) : t('unknown')});
    const broad = a.subActions?.find(x=>allowance(x) && x.isUnlimited && x.allowanceScope==='persistent_erc20') ??
      a.subActions?.find(x=>allowance(x) && x.isUnlimited);
    if (a.kind==='MULTICALL' && broad) main=measure(t('requestedPermissions'),amount(broad))+main;
    if (a.kind !== 'MULTICALL') { label = 'spender'; address = a.spender; }
    else { label = 'method'; address = r.method==='wallet_sendCalls'?'EIP-5792 · wallet_sendCalls':r.method; }
  } else if (allowance(a)) {
    label = 'spender'; address = a.spender;
    const current = m.currentRaw;
    const observed = !o.rpcEnabled ? {value:t('notQueried')} : current===undefined
      ? {value:t('unknown'),unit:t('unavailable')} : quantity(current,a.tokenAddress,false,current===String((1n<<256n)-1n));
    const limit = amount(a);
    const requested = measure(t('requested'), a.approved === false && a.amountRaw!=='0' ? {value:t('revoke')} :
      limit);
    main = a.kind === 'PERMIT2_SINGLE' || a.allowanceScope === 'time_bounded_permit2'
      ? requested : pair(measure(t('current'), observed), requested);
  } else if (a.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
    main = measure(t('permission'), {value: revoked(a) ? t('revoke') : a.approved ? t('collection') : t('unknown')});
    label = 'operator'; address = a.spender;
  } else if (m.bridge) {
    const b = m.bridge.bridgeDetails;
    main = pair(measure(t('sourceChainId'),{value:m.network}),
      measure(t('destinationChainId'), {value:b?.destinationKnown && b.destinationChainId ? networkLabel(b.destinationChainId) : t('unknown')}));
    address = focus.recipient; label = 'recipient';
  } else if (swap(focus)) {
    const input = a.nativeValueRaw && !exactOut(focus) ? quantity(a.nativeValueRaw, undefined, true) : amount(focus);
    main = pair(measure(t(exactOut(focus) ? 'max' : 'amount'), input),
      measure(t(exactOut(focus) ? 'exact' : 'min'), quantity(focus.minOutputRaw, focus.outputTokenAddress, focus.minOutputIsNative)));
    address = focus.recipient; label = 'recipient';
    if (a.outerEncoding && !a.recipient) {
      main=measure(t(a.nativeValueRaw?'native':'tradeInput'),input);
      address=a.targetContract; label='targetContract';
    }
  } else if (a.nativeValueRaw || a.amountRaw !== undefined) {
    main = a.nativeValueRaw ? measure(t('native'), quantity(a.nativeValueRaw, undefined, true)) :
      measure(a.kind === 'NFT_TRANSFER' ? t('tokenId') : t('amount'), amount(a));
    if (a.spender) {address = a.spender; label = 'spender';}
  } else if (a.bytecodeBytes !== undefined) {
    main = measure(t('code'), {value:String(a.bytecodeBytes), unit:'bytes'});
  } else {
    main = measure(t(a.selector ? 'selector' : 'method'), {value:a.selector || r.method || t('unknown')});
  }
  if (a.kind === 'CONTRACT_DEPLOYMENT' || a.kind === 'PERSONAL_SIGN' || a.kind === 'RAW_ETH_SIGN') {
    label = 'origin'; address = r.origin;
  }
  const party = m.name(address);
  const caption = address && party === address ? bold(short(address).replace('(redacted)','('+t('redacted')+')')) :
    bold(party) + (address ? code(short(address)) : '');
  return `<div class="panel"><div class="limits">${main}</div><div class="party">${t(label)} ${caption}</div>${illustrate(m.icon)}</div>`;
}

function operations(m: Model) {
  const {t} = m;
  function listOf(children:Action[],prefix=''):string {
    return children.map((a,i) => {
    const path=prefix+(i+1)+'.';
    const title = m.category(a)[0];
    const lines: string[] = [];
    const item = (key:string, value?:string) => lines.push(e(t(key)) + ' · ' + code(value || t('unknown')));
    const trade=tradeFacts(m,a);
    if (!trade && (allowance(a) || a.amountRaw !== undefined || a.tokenAddress)) {
      lines.push((exactOut(a)||a.functionName==='SETTLE_ALL'?t('max')+' · ':'')+bold(words(m.amount(a))));
      if (!a.inputIsNative && a.kind !== 'NATIVE_TRANSFER') item('tokenAddress',a.tokenAddress);
    }
    if (trade) {
      lines.push(bold(trade));
      if (a.tokenAddress) item('tokenAddress',a.tokenAddress);
    }
    if (a.targetContract && !a.commandOpcode) item('targetContract',a.targetContract);
    if (a.conditional) item('conditional',t('yes'));
    if (a.recipientRole==='router') item('recipient','Universal Router');
    if (a.deadline && a.functionName?.startsWith('UniversalRouter.execute')) item('deadline',m.date(a.deadline));
    if (a.spender || allowance(a)) item('spender',a.spender && m.name(a.spender)!==a.spender
      ? m.name(a.spender)+' · '+a.spender : a.spender);
    if (a.recipient) item('recipient',a.recipient);
    if (a.depositor) item('depositor',/^0x0{40}$/i.test(a.depositor)?'msg.sender':a.depositor.replace('(redacted)','('+t('redacted')+')'));
    if ((a.allowanceScope === 'time_bounded_permit2' && a.kind !== 'PERMIT2_BATCH') || a.kind === 'PERMIT2_SINGLE') item('expiry',m.expiry(a.deadline));
    if (a.sigDeadline) item('sigDeadline',m.date(a.sigDeadline));
    if (a.kind === 'ERC20_APPROVE' && a.allowanceScope === 'persistent_erc20' && !revoked(a)) item('expiry',t('noExpiry'));
    if (a.allowanceScope === 'one_time_permit2_transfer') item('usage',t('singleUse'));
    if (a.bridgeDetails) item('destinationChainId', a.bridgeDetails.destinationKnown && a.bridgeDetails.destinationChainId ? networkLabel(a.bridgeDetails.destinationChainId) : undefined);
    if (a.nativeValueRaw) item('native',words(m.quantity(a.nativeValueRaw,undefined,true)));
    if (!trade && a.minOutputRaw) item(exactOut(a) ? 'exact' : 'min',words(m.quantity(a.minOutputRaw,
      a.outputTokenAddress??(a.functionName==='SWEEP'?a.tokenAddress:undefined),a.minOutputIsNative)));
    if (a.unsupportedCommands?.length) item('unsupportedCommands',a.unsupportedCommands.join(', ').replaceAll('malformed input',t('invalidInput')));
    const nested=a.subActions?.length?'<ol class="items">'+listOf(a.subActions,path)+'</ol>':'';
    const name=a.kind==='ERC20_APPROVE' && a.allowanceScope==='time_bounded_permit2'?'permitOnChain':title;
    return `<li><h3>${path} ${e(t(name))} ${a.functionName ? '<span>'+e(a.functionName)+'</span>' : ''}</h3>${lines.map(l=>'<p>'+l+'</p>').join('')}${nested}</li>`;
    }).join('');
  }
  const list=listOf(m.actions[0].subActions??[]);
  return list.length ? `<section><h2>${t('operations')}</h2><ol class="items">${list}</ol></section>` : '';
}

function findingCopy(f: RiskFinding, m: Model, locale: Locale) {
  const {t} = m;
  const d = f.details;
  if (f.id === 'PERMIT2_UNLIMITED' && d?.isOneTimeTransfer && m.unknownBatch && !m.children.some(a=>a.isUnlimited && a.tokenAddress)) {
    return {title:t('singleUse'),body:t('unlimitedBatchTransfer'),icon:icons.warning};
  }
  if (f.id === 'GASLESS_PERMIT' && !revoked(m.actions[0]) && d?.sigDeadline && m.actions[0].kind === 'EIP2612_PERMIT') {
    const date = bold(m.date(String(d.sigDeadline)));
    const intro = locale === 'pt-BR' ? 'A assinatura poderia ser apresentada até' :
      locale === 'es' ? 'La firma podría presentarse hasta' : 'The signature could be submitted until';
    return {title:t('sigDeadline'), body: `${intro} ${date}.`, icon:icons.clock};
  }
  if (f.source === 'rpc_read' && d?.isTokenContractProxy === true && d.spenderName && d.proxySymbol &&
      ['OZ_LEGACY_PROXY_CONTRACT','EIP1967_PROXY_CONTRACT','CUSTOM_IMPL_PROXY_CONTRACT'].includes(f.id)) {
    const title = locale === 'pt-BR' ? `Contrato do ${d.proxySymbol} atualizável` :
      locale === 'es' ? `Contrato de ${d.proxySymbol} actualizable` : `Upgradeable ${d.proxySymbol} contract`;
    return {title, body: t('upgrade')+' '+t('proxyRecipient')+' '+bold(d.spenderName)+'.', icon:icons.layers};
  }
  if (f.id === 'PARTIAL_PROTOCOL_DECODE' && d?.functionName !== 'stETH.submit(address)') {
    const info = d?.unsupportedCommands ? t('unsupportedCommands')+' · '+e(String(d.unsupportedCommands).replaceAll('malformed input',t('invalidInput'))) : d?.commandCount ? t('router') : t('unconfirmed');
    return {title:t('partial'),body:(d?.functionName ? code(d.functionName)+' · ' : '')+info,icon:icons.layers};
  }
  if (['PERMIT2_UNLIMITED','PERMIT2_SIGNATURE'].includes(f.id) && m.actions.some(a=>a.kind==='PERMIT2_BATCH') && f.title.includes('BATCH')) {
    return {title:t('PERMIT2_BATCH'),body:t(f.id === 'PERMIT2_UNLIMITED'?'batchWarn':'batchNote'),icon:icons.layers};
  }
  const localized = localizeFinding(f, locale);
  if (locale !== 'en' && f.id === 'KNOWN_MALICIOUS_ADDRESS') localized.title = t('maliciousAddress');
  if (locale !== 'en' && typeof d?.ethAmount === 'string') {
    const localizedAmount = d.ethAmount.replace(/(\d)\.(\d)/,'$1,$2');
    localized.title = localized.title.replaceAll(d.ethAmount,localizedAmount);
    localized.explanation = localized.explanation.replaceAll(d.ethAmount,localizedAmount);
  }
  return {title:localized.title, body:e(localized.explanation), icon:f.severity==='HIGH' || f.severity==='CRITICAL' ? icons.warning : icons.layers};
}

function findings(r:SanitizedReport, m:Model, locale:Locale) {
  const {t} = m;
  const danger = r.verdict==='KNOWN_MALICIOUS' || r.verdict==='HIGH_RISK';
  const warnings = r.findings.filter(f=>f.severity!=='INFO');
  const articles = warnings.map(f=>{
    const copy = findingCopy(f,m,locale);
    const high = f.severity==='HIGH' || f.severity==='CRITICAL';
    return `<article${high?' class="danger"':''}>${copy.icon}<div><h3>${e(copy.title)} <span>· ${e(t(f.source))}</span></h3><p>${copy.body}</p></div></article>`;
  });
  return `<section class="why"><h2>${t('why')}</h2><span class="tag ${danger?'danger':r.verdict==='UNDERSTOOD'?'quiet':''}">${r.verdict==='UNDERSTOOD'?icons.check:icons.warning}${e(t(r.verdict))}</span></section>
    ${articles.join('') || '<article><p>'+t('none')+'</p></article>'}
    <p class="scope">${t('scope')}</p>`;
}

function fold(icon: string, title: string, hint: string, content: string) {
  return `<details><summary>${icon}<span>${e(title)}</span><small>${e(hint)}</small>${icons.plus}</summary><div class="fold">${content}</div></details>`;
}
function networkLabel(id: number) {
  return formatNetworkDisplayName(undefined, id);
}
function row(label: string, value: unknown) {
  return value === undefined ? '' : `<div><dt>${e(label)}</dt><dd>${code(value)}</dd></div>`;
}
function fields(m:Model, data:object, action?:Action):string {
  return Object.entries(data).map(([key,value])=>{
    if (action?.kind==='MULTICALL' && action.functionName?.includes('wallet_sendCalls') && key==='targetContract') return '';
    if (value===null && ['commandCount','unsupportedCommands','decimals','symbol'].includes(key)) return '';
    if (value===null && ['spender','spenderName'].includes(key) && !m.actions.some(a=>a.spender)) return '';
    if (value===null && key==='deadline' && 'allowanceScope' in data && data.allowanceScope==='persistent_erc20')
      return row(m.t('expiry'),m.t('noExpiry'));
    if (key==='decodedArgs' && Array.isArray(value)) return value.map((arg,i)=>
      row(m.t('arg')+' '+(i+1)+' · '+arg.name,arg.type+' · '+arg.value)).join('');
    if (key==='recipient' && !value && action?.functionName?.startsWith('UniversalRouter.execute')) return '';
    if (key==='parameterStatus') return row(m.t(key),m.t(value==='decoded'?'parametersRead':'parametersPartial'));
    if (key==='rawPreview' && action?.kind==='UNKNOWN_CALLDATA') return '';
    if (value === undefined || key === 'subActions' || key === 'summary' ||
        key === 'formattedSigDeadline' || key === 'formattedAllowanceExpiry') return '';
    if (key==='functionName' && action?.functionName?.includes('wallet_sendCalls')) return row(m.t('method'),value);
    if (key === 'isUnlimited' && action && batchTransfer(action)) return row(m.t('batchAggregate'),value?m.t('yes'):m.t('no'));
    if (value !== null && typeof value === 'object') {
      return `<div><dt>${e(m.t(key))}</dt><dd><dl>${fields(m,value)}</dl></dd></div>`;
    }
    if (key === 'sigDeadline' || key === 'deadline') {
      const expiry = key === 'deadline' && (action?.allowanceScope === 'time_bounded_permit2' || action?.kind === 'PERMIT2_SINGLE');
      const label = key==='deadline' && action?.kind==='PERMIT2_BATCH' ? 'batchDeadline' : expiry ? 'expiry' : key;
      const date = expiry ? m.expiry(value) : m.date(value);
      return row(m.t(label), value == null ? m.t('unknown') : date + ' · ' + value);
    }
    if (key==='ethAmount' && typeof value==='string' && m.locale!=='en')
      return row(m.t(key),value.replace(/(\d)\.(\d)/,'$1,$2'));
    const text = value === null ? m.t('unknown') : typeof value==='boolean' ? m.t(value?'yes':'no') : value;
    return row(m.t(key),typeof text === 'string' ? text.replace(/\(redacted\)$/,'('+m.t('redacted')+')') : text);
  }).join('');
}

function audit(r: SanitizedReport, m: Model, locale: Locale) {
  const {t} = m;
  const targets = new Set(r.networkLog.map(entry=>entry.target));
  const rows = r.networkLog.map(entry=>{
    const log = localizeNetworkLogEntry(entry,locale);
    if (locale !== 'en') {
      const purpose = entry.purpose;
      const ref = purpose.match(/0x[0-9a-f]+…?/i)?.[0];
      if (purpose.startsWith('Verified ABI lookup (Sourcify/4byte) disabled')) log.purpose=t('abiOff');
      if (purpose.startsWith('Lookup verified contract ABI on Sourcify')) log.purpose=t('abiFetch')+' · '+(ref??t('unknown'));
      if (purpose.startsWith('Reused cached Sourcify')) log.purpose=t('abiCache')+' · '+(ref??t('unknown'));
      if (purpose.startsWith('Fallback 4-byte')) log.purpose=t('fallback')+' · '+(ref??t('unknown'));
      if (purpose.startsWith('Reused cached 4-byte')) log.purpose=t('fallbackCache')+' · '+(ref??t('unknown'));
    }
    const time = m.date(entry.timestamp,true);
    const day = m.date(entry.timestamp).split(/ · | às /)[0];
    return `<tr><td>${e(log.purpose)}${targets.size>1?'<small>'+e(entry.target)+'</small>':''}${log.detail?'<small>'+e(log.detail)+'</small>':''}</td>
      <td>${code(time)}<small>${e(day)}</small></td><td>${entry.status==='ok'?icons.check:''} ${e(log.statusLabel)}</td></tr>`;
  }).join('');
  const host = targets.size === 1 ? '<p>'+code(r.networkLog[0].target)+'</p>' : '';
  const count = t('executed')+' · '+countExecutedExternalQueries(r.networkLog);
  const table = `<table><thead><tr><th>${t('query')}</th><th>${t('time')}</th><th>${t('result')}</th></tr></thead><tbody>${rows}</tbody></table>`;
  return fold(icons.globe,t('queries'),count,`${host}${rows?table:''}`);
}

function uncertainty(item:string,m:Model,locale:Locale) {
  const specific=inspectionLimit(item,m,locale);
  if (specific) return specific;
  if (locale === 'en') return item;
  const {t} = m;
  if (item.startsWith('One or more call payloads')) return t('noMatch');
  if (item.startsWith('Full EVM execution')) return t('scope');
  if (item.startsWith('On-chain RPC checks disabled')) return t('disabled');
  if (item.startsWith('Universal Router decoded statically except')) return t('unsupportedCommands')+' · '+item.split(': ').slice(1).join(': ');
  if (item.startsWith('Universal Router commands')) return t('router');
  if (item.startsWith('Contract method or order structure')) return t('partial');
  return localizeLimitation(item,locale);
}

function evidence(r:SanitizedReport,m:Model,locale:Locale) {
  const {t} = m;
  const addresses = new Map<string,{address:string;labels:Set<string>}>();
  const add=(addr:string,role:string,chain?:number,account=false)=>{
    // Masked strings are display labels, never identifiers.
    const key=account?chain+':active-account':/^0x[0-9a-f]{40}$/i.test(addr)?chain+':'+addr.toLowerCase():'masked:'+addresses.size;
    const entry=addresses.get(key)??{address:addr,labels:new Set<string>()};
    const name=chain===m.chain?m.name(addr):addr;
    if (name!==addr) entry.labels.add(name);
    entry.labels.add(role);
    addresses.set(key,entry);
  };
  for (const a of m.actions) {
    for (const key of ['spender','tokenAddress','targetContract','recipient','outputTokenAddress'] as const) {
      const addr=a[key];
      const dest=a.bridgeDetails && (key==='recipient'||key==='outputTokenAddress');
      if (addr && !(a.kind==='MULTICALL' && key==='targetContract' && r.method==='wallet_sendCalls'))
        add(addr,t(key),dest?a.bridgeDetails?.destinationChainId:m.chain,key==='recipient' && a.recipientIsAccount);
    }
  }
  const impl=r.onChain.proxyImplementation;
  const subject=r.onChain.proxyTargetAddress;
  if (impl) add(impl,subject?t('implementationOf')+' '+m.name(subject):t('proxyImplementation'),m.chain);
  const contracts=Array.from(addresses.values(),({address,labels})=>row([...labels].join(' · '),address)).join('');
  const info = r.findings.filter(f=>f.severity==='INFO').map(f=>{
    const copy = localizeFinding(f,locale);
    return `<p>${bold(copy.title)} · ${e(copy.explanation)}</p>`;
  }).join('');
  const ids = `<dl>${row(t('origin'),r.origin)}${row(t('frame'),r.topLevelOrigin)}
    ${row(t('chain'),m.network+' · '+(r.chainIdHex ?? m.chain ?? t('unknown')))}${row(t('wallet'),r.walletName ?? t('unknown'))}
    ${row(t('method'),r.method)}${row(t('verdict'),r.verdict)}${row(t('decision'),r.decision ?? t('pending'))}
    ${row(t('exposure'),r.assessment?.exposure.classification ?? t('unknown'))}
    ${row(t('confidence'),r.assessment?.confidence.classification ?? t('unknown'))}
    ${row(t('registry'),r.reputationVersion)}${row('SHA-256',r.payloadHash)}${row('Build',r.buildId)}${row(t('inspectedAt'),r.inspectedAt)}${row(t('gasLimit'),r.gasLimit)}${row(t('generated'),r.generatedAt)}${row(t('schema'),r.schema)}</dl>`;
  function record(a:Action,path=''):string {
    const missing = a.functionName?.startsWith('UniversalRouter.execute') && !a.recipient &&
      !a.subActions?.some(step=>step.bridgeDetails);
    const recipient = missing ? row(t('recipient'),t('finalRecipientUnknown')) : '';
    return `<h3>${path} ${e(t(m.category(a)[0]))}</h3><dl>${fields(m,a,a)}${recipient}</dl>`+
      (a.subActions??[]).map((sub,i)=>record(sub,path+(i+1)+'.')).join('');
  }
  const actions=record(r.decoded);
  const proofs = r.findings.map(f=>{
    const batch = f.title.includes('BATCH') && f.id.startsWith('PERMIT2_') ? m.actions.find(a=>a.kind==='PERMIT2_BATCH') : undefined;
    return `<dl>${row(evidenceLabel(f,m),f.id)}${fields(m,f.details??{},batch)}</dl>`;
  }).join('');
  // A batch-wide assessment may combine the first token with a different item's maximum.
  // Its classification is in the request record. Only individual actions can identify amounts.
  const aggregated = m.actions.some(a=>a.kind==='PERMIT2_BATCH'||a.kind==='MULTICALL'||batchTransfer(a));
  const exposure = r.assessment?.exposure.classification==='UNCONFIRMED_PARTIAL'
    ? '<dl>'+row(t('hasPersistentApproval'),t('unverifiedScope'))+'</dl>' : aggregated ? '<p>'+t('batchAggregate')+'</p>' :
    '<dl>'+fields(m,r.assessment?.exposure??{})+'</dl>';
  const limits = [...new Set([...r.limitations,...(r.assessment?.confidence.unresolvedItems??[])].map(s=>uncertainty(s,m,locale)))];
  const details = ids + actions + '<h3>RPC</h3><dl>'+fields(m,r.onChain)+'</dl>' +
    (r.assessment ? '<h3>'+t('exposure')+'</h3>'+exposure+'<dl>'+fields(m,r.assessment.counterparty)+'</dl>' : '') +
    (proofs ? '<h3>'+t('details')+'</h3>'+proofs : '') +
    (limits.length?'<h3>'+t('limits')+'</h3><ul>'+limits.map(s=>'<li>'+e(s)+'</li>').join('')+'</ul>':'');
  return `<section class="evidence"><h2>${t('evidence')}</h2>
    ${fold(icons.braces,t('addresses'),String(addresses.size)+' '+t(addresses.size===1?'address':'addressesCount'),info+(contracts?'<dl>'+contracts+'</dl>':'<p>'+t('unknown')+'</p>'))}
    ${audit(r,m,locale)}
    ${fold(icons.file,t('records'),r.method,details)}</section>`;
}
const evidenceLabel = (f:RiskFinding,m:Model) => m.t(f.source)+' · '+m.t(f.severity);

export function renderHtmlReport(r: SanitizedReport, locale: Locale = 'en'): string {
  const m = reportModel(r,locale);
  const {t} = m;
  const {decoded:a} = r;
  const blocked = r.decision === 'BLOCK';
  const resolution = r.resolution && r.resolution!=='explicit' ? r.resolution : undefined;
  const decision = blocked ? icons.block : r.decision === 'ALLOW' ? icons.arrow : icons.clock;
  const partial = m.unknownBatch ? t('incomplete') :
    a.kind==='UNKNOWN_CALLDATA' || a.kind==='TYPED_DATA_GENERIC' ? t('noMatch') :
    m.actions.some(x=>x.isPartialDecode || x.unsupportedCommands?.length) ? t('partial') : '';
  const warning = [partial, m.bridge ? t('delivery') : ''].filter(Boolean).join(' ');
  const duration = a.kind === 'PERMIT2_SINGLE' || a.allowanceScope==='time_bounded_permit2' && a.kind!=='PERMIT2_BATCH'
    ? t('expiry')+' · '+m.expiry(a.deadline) : '';
  const submission = (a.kind==='PERMIT2_SINGLE'||a.kind==='PERMIT2_BATCH'||a.kind==='PERMIT2_TRANSFER_FROM'||(a.kind==='EIP2612_PERMIT' && !a.sigDeadline))
    ? t('sigDeadline')+' · '+m.date(a.sigDeadline) : '';
  const dates = [duration,submission].filter(Boolean).join(' · ');
  const highlights=actionFacts(m,locale);
  const route=tradeFacts(m,a);
  if (route) highlights.push(route);
  if (a.kind==='MULTICALL') for (const grant of a.subActions??[]) {
    if (grant.kind!=='ERC20_APPROVE' || !grant.spender) continue;
    const viaPermit=grant.allowanceScope==='time_bounded_permit2';
    highlights.push([viaPermit?t('permitOnChain'):'ERC-20',words(m.amount(grant)),m.name(grant.spender),
      viaPermit?m.expiry(grant.deadline):t('noExpiry')].join(' · '));
  }
  return `<!doctype html>
<html lang="${e(locale)}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'none'; connect-src 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approval Lens — ${t('title')} · ${e(m.title)}</title><style>${css}</style></head>
<body><main>
<header>${icons.logo}<span class="sep"></span><span class="headtitle">${t('report')}</span>
<label class="toggle"><input type="checkbox" aria-label="${t('theme')}"><span>${icons.sun}${icons.moon}</span></label></header>
<section class="intro">
<div class="meta"><span>${icons.globe}${e(r.origin.replace(/^https:\/\//,''))}</span><span>${m.chain===1?icons.ethereum:icons.layers}${e(m.network)}</span><span>${icons.wallet}${e(r.walletName||t('unknown'))}</span></div>
${r.topLevelOrigin ? '<p>'+t('frame')+' · '+e(r.topLevelOrigin)+'</p>' : ''}
<div class="title"><h1>${e(m.title)}</h1><span class="decision${blocked?'':' neutral'}">${decision}${e(t(resolution??r.decision??'pending'))}</span></div>
<p>${resolution?t('automaticBlock'):decisionText(r,m,locale)}</p></section>
${panel(r,m)}${highlights.map(line=>'<p class="scope">'+e(line)+'</p>').join('')}${dates ? '<p class="deadlines">'+e(dates)+'</p>':''}${findings(r,m,locale)}
${warning?'<p class="scope">'+e(warning)+'</p>':''}
${operations(m)}<p class="scope">${e(auditFacts(r.networkLog,locale))}</p>${evidence(r,m,locale)}
<footer><div>${icons.lock}<p>${t('privacy')}</p></div><div class="stamp"><span>Approval Lens</span><span>${t('generated')} ${e(m.date(r.generatedAt))}</span></div></footer>
</main></body></html>`.replaceAll('(redacted)','('+t('redacted')+')');
}
