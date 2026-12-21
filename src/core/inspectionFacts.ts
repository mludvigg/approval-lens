import { countExecutedExternalQueries } from './abiLookup';
import { reportModel, batchTransfer, exactOut, type Model } from './htmlReport/model';
import type { DecodedAction, InspectionResult, Locale, NetworkLogEntry } from './types';

export const viewModel = (result:InspectionResult,locale:Locale) =>
  reportModel({...result,chainIdHex:result.request.chainIdHex},locale);
export const language = (locale:Locale) => (en:string,pt:string,es:string) =>
  locale==='pt-BR'?pt:locale==='es'?es:en;
const words = (q:ReturnType<Model['quantity']>) => [q.value,q.unit].filter(Boolean).join(' ');
export const isRevoke = (a:DecodedAction) => a.kind==='ERC20_APPROVE' && a.amountRaw==='0' &&
  a.allowanceScope!=='time_bounded_permit2';

export function actionFacts(m:Model, locale:Locale, a=m.actions[0]):string[] {
  const l=language(locale), t=m.t;
  const eth=(raw?:string)=>words(m.quantity(raw,undefined,true));
  const addr=(s?:string)=>s && /^0x[0-9a-f]{40}$/i.test(s) ? s.slice(0,6)+'…'+s.slice(-4) :
    s?.replace('(redacted)','('+t('redacted')+')') ?? t('unknown');
  if (isRevoke(a)) return [l('If confirmed successfully, this transaction resets this address’s allowance to zero.',
    'Se confirmada com sucesso, esta transação zera a permissão desse endereço.',
    'Si se confirma con éxito, esta transacción pone a cero el permiso de esta dirección.')];
  if (a.functionName==='stETH.submit(address)') {
    const referral=a.decodedArgs?.find(f=>f.name==='_referral')?.value;
    return [`Lido · ${l('Stake','Staking de','Staking de')} ${eth(a.nativeValueRaw)}`,
      `${l('Referral','Indicação','Referencia')} · ${referral==='0x'+'0'.repeat(40)?l('None','Nenhuma','Ninguna'):addr(referral)}`,
      l('stETH output not simulated.','A quantidade de stETH não foi simulada.','No se simuló la cantidad de stETH.')];
  }
  if (a.orderDetails) {
    const order=a.orderDetails;
    return [`CoW Swap · ${t('native')} ${eth(a.nativeValueRaw)}`,
      `${l('Sale','Venda','Venta')} ${eth(order.sellAmountRaw)} + ${l('fee','taxa','comisión')} ${eth(order.feeAmountRaw)}`,
      `${l('Full order minimum','Mínimo da ordem completa','Mínimo de la orden completa')} · ${words(m.quantity(order.buyAmountRaw,a.outputTokenAddress))} · ${addr(a.outputTokenAddress)}`,
      `${t('recipient')} · ${addr(a.recipient)}`, `${l('Valid until','Válida até','Válida hasta')} · ${m.date(a.deadline)}`,
      `${l('Partial fills (pro rata)','Execução parcial (proporcional)','Ejecución parcial (proporcional)')} · ${order.partiallyFillable?t('yes'):t('no')}`,
      l('Order request only. Fill unknown.','Pedido de ordem. Execução desconhecida.','Solicitud de orden. Ejecución desconocida.')];
  }
  if (batchTransfer(a)) return [t('singleUse'), ...(m.unknownBatch?[t('incomplete')]:[]),
    ...(a.subActions??[]).map((x,i)=>`${i+1}. ${words(m.amount(x))} · ${addr(x.tokenAddress)} → ${addr(x.spender)}`)];
  if (a.kind==='EIP2612_PERMIT' && a.amountRaw!=='0') return [
    `${t('sigDeadline')} · ${m.date(a.sigDeadline??a.deadline)}`,
    l('The allowance can last until spent or revoked. Only this permit was reviewed.',
      'A permissão pode durar até o uso ou a revogação. Só este permit foi analisado.',
      'El permiso puede durar hasta su uso o revocación. Solo se analizó este permiso.'),
    ...(a.isUnlimited?[l('If available, choose Partial approval in the app and limit the amount to what you intend to use.',
      'Se disponível, escolha Aprovação parcial no aplicativo e limite o valor ao que pretende usar.',
      'Si está disponible, elige Aprobación parcial en la aplicación y limita el importe a lo que piensas usar.')]:[])];
  return [];
}

// Render declared constraints independently of the simulated or realized outcome.
export function operationFacts(m:Model,locale:Locale) {
  const l=language(locale),t=m.t,root=m.actions[0];
  const lines:string[]=[];
  function walk(a:DecodedAction,path:string) {
    const fn=a.functionName??a.kind;
    const route=fn.startsWith('UniversalRouter.execute');
    const parts:string[]=[];
    if (a.conditional) parts.push(t('conditional'));
    if (a.commandOpcode) parts.push(a.commandOpcode);
    if (a.targetContract && !a.commandOpcode) parts.push(a.targetContract);
    if (a.amountRaw!==undefined || a.isUnlimited) {
      const max=exactOut(a) || fn==='SETTLE_ALL' || (route && a.subActions?.some(s=>exactOut(s)||s.subActions?.some(exactOut)));
      parts.push((max?t('max')+' · ':'')+words(m.amount(a)));
    }
    if (a.tokenAddress) parts.push(a.tokenAddress);
    if (a.spender) parts.push(`${t('spender')} · ${m.name(a.spender)}`+(m.name(a.spender)!==a.spender?' '+a.spender:''));
    if (a.allowanceScope==='one_time_permit2_transfer') parts.push(t('singleUse'));
    if (a.allowanceScope==='persistent_erc20' && a.amountRaw!=='0') parts.push(t('noExpiry'));
    if (a.allowanceScope==='time_bounded_permit2') parts.push(t('expiry')+' · '+m.expiry(a.deadline));
    if (a.sigDeadline) parts.push(t('sigDeadline')+' · '+m.date(a.sigDeadline));
    if (a.amountSource) parts.push(a.amountSource==='open_delta'?l('Open delta','Saldo em aberto','Saldo abierto'):l('Router balance','Saldo do roteador','Saldo del router'));
    if (a.outputTokenAddress) parts.push('→ '+a.outputTokenAddress);
    if (a.minOutputRaw!==undefined) {
      const exact=exactOut(a) || (route && !a.subActions?.some(s=>s.functionName==='UNWRAP_WETH') &&
        a.subActions?.some(s=>exactOut(s)||s.subActions?.some(exactOut)));
      parts.push((exact?t('exact'):t('min'))+' · '+words(m.quantity(a.minOutputRaw,a.outputTokenAddress,a.minOutputIsNative)));
    }
    if (a.recipientRole || a.recipient || (route && !a.bridgeDetails)) parts.push(t('recipient')+' · '+
      (a.recipientRole==='router'?'Universal Router':a.recipient??t('unknown')));
    if (route && !a.subActions?.some(s=>s.bridgeDetails) && !a.outputTokenAddress && !a.minOutputIsNative)
      parts.push(l('Final output unverified','Saída final não verificada','Salida final sin verificar'));
    if (a.unsupportedCommands?.length) parts.push(t('unsupportedCommands')+' · '+a.unsupportedCommands.join(', '));
    if (a.isPartialDecode && (batchTransfer(root)||fn==='V4_UNKNOWN')) parts.push(t('partial'));
    if (a.decimalSource) parts.push(t('decimalSource')+' · '+a.decimalSource);
    if (a.commandOpcode && a.decodedArgs) parts.push(...a.decodedArgs.map(f=>f.name+' = '+f.value));
    lines.push([path+' '+fn,...parts].join(' · '));
    a.subActions?.forEach((item,i)=>walk(item,path+'.'+(i+1)));
  }
  if (root.functionName?.startsWith('UniversalRouter.execute')) walk(root,'1');
  else root.subActions?.forEach((item,i)=>walk(item,String(i+1)));
  return lines;
}

export function auditFacts(log:NetworkLogEntry[],locale:Locale) {
  const l=language(locale);
  const counts=[
    l('Attempts','Tentativas','Intentos')+' '+countExecutedExternalQueries(log),
    l('Failed','Falhas','Fallos')+' '+countExecutedExternalQueries(log.filter(x=>x.status==='error')),
    l('Skipped','Ignoradas','Omitidas')+' '+log.filter(x=>x.status==='skipped').length,
    l('Records','Registros','Registros')+' '+log.length,
    l('No EVM simulation','Sem simulação EVM','Sin simulación EVM')];
  if (log.some(x=>x.status==='error' && x.purpose.includes('implementation()'))) counts.push(
    l('Failed implementation() check. This alone confirms neither a proxy nor a failed transaction.',
      'A consulta auxiliar implementation() falhou. Isso não confirma proxy nem falha da transação.',
      'Falló la consulta auxiliar implementation(). Esto no confirma un proxy ni un fallo de la transacción.'));
  return counts.join(' · ');
}

/** One execution, separated from permission caps. Only promote the decoder's verified delivery. */
export function tradeFacts(m:Model,route:DecodedAction):string {
  const t=m.t;
  if (!route.functionName?.startsWith('UniversalRouter.execute') || route.subActions?.some(a=>a.bridgeDetails)) return '';
  const legs=route.subActions?.flatMap(s=>s.functionName==='V4_SWAP'?s.subActions??[]:[s])??[];
  const trades=legs.filter(l=>l.functionName?.includes('_SWAP_EXACT_'));
  const trade=trades.length===1?trades[0]:undefined;
  const lines=[(trade && exactOut(trade)?t('max'):t('tradeInput'))+' · '+
    (trade ? words(m.amount(trade)) : route.nativeValueRaw ? words(m.quantity(route.nativeValueRaw,undefined,true)) : t('unknown'))];
  if (route.inputIsNative && trade?.tokenAddress && legs.some(a=>a.functionName==='WRAP_ETH'))
    lines.unshift(t('native')+' · '+words(m.quantity(route.nativeValueRaw,undefined,true)));
  if (route.minOutputIsNative && trade?.outputTokenAddress && legs.some(a=>a.functionName==='UNWRAP_WETH'))
    lines.push(t('intermediate')+' · WETH');
  if (route.recipient && (route.outputTokenAddress || route.minOutputIsNative)) {
    lines.push((exactOut(route)?t('exact'):t('min'))+' · '+words(m.quantity(route.minOutputRaw,route.outputTokenAddress,route.minOutputIsNative)));
    lines.push(t('recipient')+' · '+(/^0x[0-9a-f]{40}$/i.test(route.recipient)?route.recipient.slice(0,6)+'…'+route.recipient.slice(-4):route.recipient.replace('(redacted)','('+t('redacted')+')')));
  } else lines.push(t('finalUnknown'));
  return lines.join(' · ');
}
