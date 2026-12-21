import { actionFacts, isRevoke, tradeFacts, viewModel } from './inspectionFacts';
import { batchTransfer } from './htmlReport/model';
import { formatUnits } from 'viem';
import { isUnlimitedAmount, shortAddr } from './decoders/calldata';
import { getMessages, localizeActionSummary } from './i18n';
import { formatNetworkDisplayName, getNativeCurrencySymbol } from './networks';
import { checkMaliciousAddress, lookupKnownContract } from './reputation';
import type {
  DecodedAction,
  InspectionRequest,
  InspectionResult,
  Locale,
  RiskFinding,
  Severity,
} from './types';

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

export function sortFindingsBySeverity(findings: RiskFinding[]): RiskFinding[] {
  return [...findings].sort(
    (a, b) => (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99),
  );
}

export function formatTokenAmount(
  raw?: string,
  decimals?: number,
  symbol?: string,
  isUnlimited?: boolean,
  includeRaw = false,
  locale: Locale = 'en',
): string {
  const msg = getMessages(locale);
  if (isUnlimited) {
    const base = `${msg.unlimitedWord}${symbol ? ` ${symbol}` : ''}`;
    return includeRaw && raw ? `${base} (raw: ${raw})` : base;
  }
  if (!raw) return '—';
  if (decimals !== undefined) {
    try {
      const formatted = formatUnits(BigInt(raw), decimals);
      const clean = addThousandsSeparators(formatted, locale);
      const base = `${clean}${symbol ? ` ${symbol}` : ''}`;
      return includeRaw ? `${base} (raw: ${raw})` : base;
    } catch {
      return raw;
    }
  }
  return `${raw} ${msg.rawUnitsWord}`;
}

function addThousandsSeparators(numStr: string, locale: Locale = 'en'): string {
  const [intPart, fracPart] = numStr.split('.');
  const thousandsSep = locale === 'en' ? ',' : '.';
  const decimalSep = locale === 'en' ? '.' : ',';
  const formattedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, thousandsSep);
  if (!fracPart) return formattedInt;

  return `${formattedInt}${decimalSep}${fracPart}`;
}

const MAX_UINT48 = (1n << 48n) - 1n;
const MAX_UINT256 = (1n << 256n) - 1n;

export function parseDeadlineEpochSeconds(deadline?: string): bigint | null {
  if (!deadline || !deadline.trim()) return null;
  try {
    const val = BigInt(deadline.trim());
    return val < 0n || val > MAX_UINT256 ? null : val;
  } catch {
    return null;
  }
}

export function isDeadlineExpired(deadline?: string, nowMs: number = Date.now()): boolean {
  const seconds = parseDeadlineEpochSeconds(deadline);
  if (seconds === null) return false;
  if (seconds <= 0n) return true;
  const nowSec = BigInt(Math.floor(nowMs / 1000));
  return seconds < nowSec;
}

function formatRelativeDuration(diffSec: bigint, locale: Locale, isPast: boolean): string {
  const abs = diffSec < 0n ? -diffSec : diffSec;
  let qty: string;
  if (abs < 60n) {
    qty = locale === 'en' ? '<1m' : '<1 min';
  } else if (abs < 3600n) {
    const m = abs / 60n;
    qty = locale === 'en' ? `${m}m` : `${m} min`;
  } else if (abs < 86400n) {
    const h = abs / 3600n;
    qty = `${h}h`;
  } else if (abs < 31536000n) {
    const d = abs / 86400n;
    qty = `${d}d`;
  } else {
    const y = abs / 31536000n;
    qty = locale === 'en' ? `~${y}y` : locale === 'pt-BR' ? `~${y}a` : `~${y}a`;
  }

  if (isPast) {
    if (locale === 'pt-BR') return `Expirado há ${qty}`;
    if (locale === 'es') return `Expirado hace ${qty}`;
    return `Expired ${qty} ago`;
  }
  if (locale === 'pt-BR') return `em ${qty}`;
  if (locale === 'es') return `en ${qty}`;
  return `in ${qty}`;
}

export function formatDeadline(
  deadline?: string,
  locale: Locale = 'en',
  nowMs: number = Date.now(),
  includeRelative = false,
): string {
  if (!deadline || !deadline.trim()) return '—';
  const msg = getMessages(locale);
  const trimmed = deadline.trim();
  const seconds = parseDeadlineEpochSeconds(trimmed);
  if (seconds === MAX_UINT48 || seconds === MAX_UINT256) return msg.neverExpires;
  if (seconds === null || seconds > 8640000000000n) {
    return locale === 'pt-BR' ? 'Data inválida ou fora do intervalo'
      : locale === 'es' ? 'Fecha no válida o fuera de rango' : 'Invalid or out-of-range date';
  }
  if (seconds === 0n) return msg.immediateExpired;
  const date = new Date(Number(seconds) * 1000);
  if (Number.isNaN(date.getTime())) return trimmed;
  const intlLocale = locale === 'en' ? 'en-US' : locale;
  const datePart = new Intl.DateTimeFormat(intlLocale, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
  const timePart = new Intl.DateTimeFormat('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: seconds % 60n ? '2-digit' : undefined,
    hour12: false,
    timeZone: 'UTC',
  }).format(date);
  const formatted = `${datePart}, ${timePart} UTC`;

  const nowSec = BigInt(Math.floor(nowMs / 1000));
  if (seconds < nowSec) {
    return `${formatted} (${formatRelativeDuration(nowSec - seconds, locale, true)})`;
  }
  if (includeRelative) {
    return `${formatted} (${formatRelativeDuration(seconds - nowSec, locale, false)})`;
  }
  return formatted;
}

export function formatPermit2Expiration(raw: string | undefined, locale: Locale): string {
  if (!raw) return getMessages(locale).unknownDurationValue;
  if (raw === '0') return locale === 'pt-BR' ? 'No bloco de execução' :
    locale === 'es' ? 'En el bloque de ejecución' : 'At the execution block timestamp';
  const seconds = parseDeadlineEpochSeconds(raw);
  if (seconds === null || seconds > MAX_UINT48) return getMessages(locale).unknownDurationValue;
  return formatDeadline(raw, locale);
}

export function formatCurrentOnChainAllowance(
  result: InspectionResult,
  locale: Locale = 'en',
): string | null {
  const { decoded, onChain } = result;
  const isTokenAllowanceRequest =
    decoded.kind === 'ERC20_APPROVE' ||
    decoded.kind === 'ERC20_INCREASE_ALLOWANCE' ||
    decoded.kind === 'ERC20_DECREASE_ALLOWANCE' ||
    decoded.kind === 'EIP2612_PERMIT';
  if (!isTokenAllowanceRequest || decoded.allowanceScope === 'time_bounded_permit2') return null;

  if (!onChain.rpcEnabled) {
    if (locale === 'pt-BR') return 'Não consultada (modo local)';
    if (locale === 'es') return 'No consultado (modo local)';
    return 'Not queried (local-only mode)';
  }

  if (onChain.currentAllowanceRaw === undefined || viewModel(result,locale).currentRaw === undefined ||
      (result.request.account && result.request.account.toLowerCase() !== decoded.owner?.toLowerCase())) {
    if (locale === 'pt-BR') return 'Indisponível (consulta RPC falhou ou não suportada)';
    if (locale === 'es') return 'No disponible (falló la consulta RPC o no soportada)';
    return 'Unavailable (RPC query failed or unsupported)';
  }

  try {
    const rawBig = BigInt(onChain.currentAllowanceRaw);
    const sym =
      onChain.tokenSymbol ??
      lookupKnownContract(onChain.allowanceToken ?? decoded.tokenAddress, onChain.chainId)?.symbol;
    const dec =
      onChain.tokenDecimals ??
      lookupKnownContract(onChain.allowanceToken ?? decoded.tokenAddress, onChain.chainId)?.decimals;
    if (rawBig === 0n) {
      const zeroStr = `0${sym ? ` ${sym}` : ''}`;
      if (locale === 'pt-BR') return `${zeroStr} (nenhuma ativa)`;
      if (locale === 'es') return `${zeroStr} (ninguno activo)`;
      return `${zeroStr} (none active)`;
    }
    const unlim = isUnlimitedAmount(rawBig, 256);
    const formatted = formatTokenAmount(
      onChain.currentAllowanceRaw,
      dec,
      sym,
      unlim,
      false,
      locale,
    );
    if (locale === 'pt-BR') return `${formatted} (já ativa on-chain)`;
    if (locale === 'es') return `${formatted} (ya activo on-chain)`;
    return `${formatted} (currently active on-chain)`;
  } catch {
    return onChain.currentAllowanceRaw;
  }
}

function describeActor(
  address?: string,
  locale: Locale = 'en',
  chainId?: number,
): string {
  if (!address) return getMessages(locale).unknownAddress;
  const bad = checkMaliciousAddress(address);
  if (bad) return `${bad.label} (${shortAddr(address)})`;
  const known = lookupKnownContract(address, chainId);
  if (known) return `${known.name} (${shortAddr(address)})`;
  return shortAddr(address);
}

export function collectBridgeActions(action: DecodedAction): DecodedAction[] {
  return [action, ...collectNestedActions(action)].filter(a => a.bridgeDetails);
}

function routeLimitations(action: DecodedAction, locale: Locale): string {
  const all = [action, ...collectNestedActions(action)];
  const v4 = all.some(a => a.functionName === 'V4_SWAP');
  const partial = all.some(a => a.unsupportedCommands?.length);
  const bridge = all.some(a => a.bridgeDetails);
  if (!partial && !bridge) return '';
  const prefix = v4 ? 'Uniswap V4 · ' : '';
  const unresolved = locale === 'pt-BR' ? 'Comandos internos não foram verificados. O resultado não foi simulado.'
    : locale === 'es' ? 'Algunos comandos no fueron verificados. El resultado no fue simulado.'
    : 'Internal commands were not verified. The outcome was not simulated.';
  const destination = bridge
    ? (locale === 'pt-BR' ? 'Depósito via ponte solicitado. Entrega não confirmada.' : locale === 'es'
      ? 'Depósito por puente solicitado. Entrega sin confirmar.' : 'Bridge deposit requested. Delivery unconfirmed.')
    : (locale === 'pt-BR' ? 'Saída final não verificada.' : locale === 'es'
      ? 'Salida final sin verificar.' : 'Final output unverified.');
  return prefix + (partial ? unresolved + ' ' : '') + destination;
}

export function buildPlainEnglishSummary(
  result: InspectionResult,
  locale: Locale = 'en',
): string {
  const { decoded, onChain } = result;
  if (batchTransfer(decoded) || decoded.orderDetails || decoded.functionName === 'stETH.submit(address)' || isRevoke(decoded))
    return actionFacts(viewModel(result,locale),locale).join(' · ');
  const msg = getMessages(locale);
  const symbol = onChain.tokenSymbol;
  const decimals = onChain.tokenDecimals;
  const formattedAmt = formatTokenAmount(
    decoded.amountRaw,
    decimals,
    symbol,
    decoded.isUnlimited,
    false,
    locale,
  );
  const chainId = onChain.chainId;
  const nativeSymbol = getNativeCurrencySymbol(chainId);
  const actor = describeActor(
    decoded.spender ?? decoded.recipient ?? decoded.targetContract,
    locale,
    chainId,
  );
  const expiry = decoded.deadline ? formatDeadline(decoded.deadline, locale) : null;
  if (decoded.kind === 'EIP2612_PERMIT') {
    const submission = decoded.sigDeadline ?? decoded.deadline;
    const date = submission ? formatDeadline(submission, locale) : msg.unknownDurationValue;
    const scope = decoded.isUnlimited ? (symbol ?? 'tokens') : formattedAmt;
    const revoked = decoded.approved === false || decoded.amountRaw === '0';
    const timing = `${msg.sigSubmissionDeadlineLabel}: ${date}.`;
    if (locale === 'pt-BR') {
      if (revoked) return `Esta assinatura pode revogar a permissão de ${actor}. ${timing}`;
      return decoded.isUnlimited
        ? `Esta assinatura pode autorizar ${actor} a gastar ${scope} sem limite. ${timing} Após o envio, a permissão pode incluir saldos futuros, conforme a lógica do contrato, até ser alterada ou revogada.`
        : `Esta assinatura pode autorizar ${actor} a gastar até ${scope}. ${timing} A permissão não expira automaticamente nessa data. Vale até o uso, alteração ou revogação.`;
    }
    if (locale === 'es') {
      if (revoked) return `Esta firma puede revocar el permiso de ${actor}. ${timing}`;
      return decoded.isUnlimited
        ? `Esta firma puede autorizar a ${actor} a gastar ${scope} sin límite. ${timing} Una vez enviada, el permiso puede incluir saldos futuros, según el contrato, hasta que se cambie o revoque.`
        : `Esta firma puede autorizar a ${actor} a gastar hasta ${scope}. ${timing} El permiso no vence automáticamente en esa fecha. Sigue vigente hasta su uso, cambio o revocación.`;
    }
    if (revoked) return `This signature can revoke the allowance for ${actor}. ${timing}`;
    return decoded.isUnlimited
      ? `This signature can authorize ${actor} to spend unlimited ${scope}, including future balances where contract behavior permits. ${timing} Once submitted, the allowance can persist until changed or revoked.`
      : `This signature can authorize ${actor} to spend up to ${scope}. ${timing} The allowance does not automatically expire at that deadline. It lasts until used, changed or revoked.`;
  }
  const deadlineAlreadyPast = isDeadlineExpired(decoded.deadline);
  const nativeEthClause =
    decoded.nativeValueRaw && decoded.nativeValueRaw !== '0'
      ? formatTokenAmount(decoded.nativeValueRaw, 18, nativeSymbol, false, false, locale)
      : null;

  if (decoded.kind === 'ERC20_APPROVE' && decoded.allowanceScope === 'time_bounded_permit2') {
    const end = formatPermit2Expiration(decoded.deadline, locale);
    if (locale === 'pt-BR') return `Permissão Permit2 para ${actor} de ${formattedAmt}. Validade da permissão: ${end}.`;
    if (locale === 'es') return `Permiso Permit2 para ${actor} de ${formattedAmt}. Vencimiento del permiso: ${end}.`;
    return `Permit2 allowance for ${actor} of ${formattedAmt}. Allowance expiration: ${end}.`;
  }
  if (decoded.kind === 'PERMIT2_BATCH') {
    const steps = decoded.subActions?.map(action =>
      localizeActionSummary(action, locale, addr => lookupKnownContract(addr, chainId))).join('. ');
    return `${msg.sigSubmissionDeadlineLabel}: ${formatDeadline(decoded.sigDeadline, locale)}. ${steps ?? msg.unknownDurationValue}`;
  }
  if (decoded.kind === 'MULTICALL' && result.verdict !== 'KNOWN_MALICIOUS' &&
      !result.findings.some(f => f.severity === 'CRITICAL')) {
    const stages = (decoded.subActions ?? []).map(action =>
      localizeActionSummary(action, locale, addr => lookupKnownContract(addr, chainId)));
    if (stages.length) return [...stages, routeLimitations(decoded, locale)].filter(Boolean).join('. ');
  }
  const formatCowBuyAmount = (): string => {
    if (!decoded.cowOrderDetails) return '?';
    const knownBuy = lookupKnownContract(decoded.cowOrderDetails.buyToken, chainId);
    if (knownBuy?.decimals !== undefined) {
      return formatTokenAmount(
        decoded.cowOrderDetails.buyAmountRaw,
        knownBuy.decimals,
        knownBuy.symbol,
        false,
        false,
        locale,
      );
    }
    return `${decoded.cowOrderDetails.buyAmountRaw} ${msg.rawUnitsWord} (${shortAddr(decoded.cowOrderDetails.buyToken)})`;
  };

  if (locale === 'pt-BR') {
    const expiryClause =
      expiry && expiry !== '—'
        ? expiry === msg.neverExpires
          ? ' sem data de expiração'
          : deadlineAlreadyPast
            ? ` (com prazo já vencido em ${expiry})`
            : ` até ${expiry}`
        : '';

    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return `Você está revogando a permissão de ${actor} para gastar seus ${symbol ?? 'tokens'}.`;
        }
        return decoded.isUnlimited
          ? `Você está dando a ${actor} permissão para retirar TODO o seu saldo de ${symbol ?? 'tokens'} (atual e futuro)${expiryClause} sem perguntar novamente.`
          : `Você está autorizando ${actor} a gastar até ${formattedAmt} da sua carteira${expiryClause} sem perguntar novamente.`;
      case 'ERC20_INCREASE_ALLOWANCE':
        return decoded.isUnlimited
          ? `Você está aumentando o limite de gasto de ${actor} para TODO o seu saldo de ${symbol ?? 'tokens'} sem nova confirmação.`
          : `Você está aumentando o limite de gasto de ${actor} em ${formattedAmt} da sua carteira.`;
      case 'ERC20_DECREASE_ALLOWANCE':
        return `Você está reduzindo o limite de gasto de ${actor} em ${formattedAmt}.`;
      case 'ERC20_TRANSFER':
      case 'ERC20_TRANSFER_FROM':
        return `Você está enviando imediatamente ${formattedAmt} diretamente para ${describeActor(decoded.recipient, locale)}.`;
      case 'NFT_SET_APPROVAL_FOR_ALL':
        return decoded.approved
          ? `Você está dando a ${actor} controle total para transferir TODOS os seus NFTs da coleção ${shortAddr(decoded.targetContract)} quando quiser.`
          : `Você está revogando o acesso de ${actor} para transferir seus NFTs da coleção ${shortAddr(decoded.targetContract)}.`;
      case 'NFT_TRANSFER':
        return `Você está transferindo o NFT #${decoded.amountRaw ?? '?'} diretamente para ${describeActor(decoded.recipient, locale)}.`;
      case 'PERMIT2_SINGLE': {
        const sigText = decoded.sigDeadline ? formatDeadline(decoded.sigDeadline, locale) : null;
        const allowExp = formatPermit2Expiration(decoded.deadline, locale);
        return decoded.isUnlimited
          ? `Esta assinatura Permit2 pode conceder a ${actor} permissão ILIMITADA sobre seus ${symbol ?? 'tokens'}${allowExp && allowExp !== '—' ? ` (expiração da permissão: ${allowExp})` : ''}${sigText && sigText !== '—' ? `, enviável até ${sigText}` : ''}.`
          : `Esta assinatura Permit2 pode autorizar ${actor} a retirar até ${formattedAmt}${allowExp && allowExp !== '—' ? ` (expiração da permissão: ${allowExp})` : ''}${sigText && sigText !== '—' ? `, enviável até ${sigText}` : ''}.`;
      }
      case 'PERMIT2_TRANSFER_FROM': {
        const sigText = (decoded.sigDeadline ?? decoded.deadline)
          ? formatDeadline(decoded.sigDeadline ?? decoded.deadline, locale)
          : null;
        return `Esta assinatura Permit2 (SignatureTransfer) pode autorizar ${actor} a movimentar até ${formattedAmt} uma única vez por nonce (não cria permissão contínua)${sigText && sigText !== '—' ? `, enviável até ${sigText}` : ''}.`;
      }
      case 'SEAPORT_ORDER':
        if (decoded.seaportDetails?.zeroConsiderationToOfferer) {
          return `PERIGO: Você está oferecendo ${decoded.seaportDetails.offerCount} ativo(s) em uma ordem Seaport que paga 0 de volta para sua carteira — padrão clássico de golpe phishing de NFT.`;
        }
        return `Você está assinando uma ordem off-chain oferecendo ${decoded.seaportDetails?.offerCount ?? 'seus'} ativo(s) por ${decoded.seaportDetails?.considerationCount ?? 'itens'} de contraprestação. Verifique o valor recebido.`;
      case 'BLUR_ORDER':
        if (decoded.functionName === 'Blur.BulkOrderRoot') {
          return `Você está assinando uma raiz Merkle em lote da Blur autorizando múltiplas listagens de NFTs de uma vez. Os preços individuais estão ocultos no hash.`;
        }
        if (decoded.approved) {
          return `PERIGO: Você está assinando uma ordem Blur listando seu NFT da coleção ${shortAddr(decoded.tokenAddress)} por 0 (ou poeira) — um invasor pode capturá-lo de graça.`;
        }
        return `Você está assinando uma ordem off-chain da Blur na coleção ${shortAddr(decoded.tokenAddress)}. Confira o preço e a direção da ordem.`;
      case 'COW_ORDER':
        if (decoded.cowOrderDetails?.zeroBuyAmount) {
          return `PERIGO: Você está assinando uma ordem CoW Swap vendendo ${formattedAmt} em troca de 0 de retorno — seus tokens podem ser drenados gratuitamente.`;
        }
        if (decoded.cowOrderDetails?.thirdPartyReceiver) {
          return `ATENÇÃO: Você está assinando uma ordem CoW Swap vendendo ${formattedAmt} por pelo menos ${formatCowBuyAmount()}, mas enviando o valor recebido para outra carteira (${shortAddr(decoded.cowOrderDetails.receiver)}).`;
        }
        return `Você está assinando uma ordem de swap sem gás na CoW Protocol vendendo ${formattedAmt} por pelo menos ${formatCowBuyAmount()}${expiryClause}.`;
      case 'EIP7702_AUTHORIZATION':
        return `PERIGO: Você está instalando código de contrato inteligente (EIP-7702) diretamente no endereço da sua carteira pessoal delegando execução para ${actor}${decoded.eip7702Details?.hasCrossChainWildcard ? ' em TODAS as redes EVM (chainId = 0)' : ''}.`;
      case 'SOURCIFY_DECODED':
        return `Você está chamando a função verificada ${decoded.functionName ?? 'desconhecida'} em ${
          decoded.contractName
            ? `${decoded.contractName} (${shortAddr(decoded.targetContract)})`
            : describeActor(decoded.targetContract, locale)
        }${nativeEthClause ? ` e enviando ${nativeEthClause} da sua carteira` : ''}. Revise os parâmetros decodificados abaixo antes de assinar.`;
      case 'MULTICALL':
        return `Você está executando um lote agrupado de ${decoded.subActions?.length ?? 'várias'} operações em uma única transação. Confira cada etapa, ativo e escopo de permissão abaixo.`;
      case 'CONTRACT_DEPLOYMENT':
        return `Você está implantando um novo contrato inteligente on-chain (${decoded.bytecodeBytes ?? 0} bytes de bytecode)${nativeEthClause ? ` enviando ${nativeEthClause}` : ''}. Bytecode de inicialização não é auditado estaticamente.`;
      case 'PROTOCOL_CALL': {
        if (
          decoded.functionName?.startsWith('UniversalRouter.execute') &&
          decoded.minOutputRaw !== undefined
        ) {
          const outKnown = decoded.minOutputIsNative
            ? null
            : lookupKnownContract(decoded.outputTokenAddress, decoded.bridgeDetails ? decoded.bridgeDetails.destinationChainId : onChain.chainId);
          const minHuman = decoded.minOutputIsNative
            ? formatTokenAmount(decoded.minOutputRaw, 18, nativeSymbol, false, false, locale)
            : formatTokenAmount(
                decoded.minOutputRaw,
                outKnown?.decimals,
                outKnown?.symbol ?? shortAddr(decoded.outputTokenAddress),
                false,
                false,
                locale,
              );
          const inputPart = nativeEthClause
            ? ` enviando ${nativeEthClause}`
            : '';
          return `Você está executando uma troca no Uniswap Universal Router${inputPart} com saída mínima declarada de ${minHuman} (não simulado; taxas de rede aplicadas à parte).`;
        }
        return `${decoded.summary}${nativeEthClause ? ` (enviando ${nativeEthClause})` : ''}. Verifique os valores e o destinatário abaixo.`;
      }
      case 'NATIVE_TRANSFER':
        return decoded.amountRaw && decoded.amountRaw !== '0'
          ? `Você está enviando ${formatTokenAmount(decoded.amountRaw, 18, nativeSymbol, false, false, locale)} diretamente para ${describeActor(decoded.recipient, locale)}.`
          : `Você está enviando uma transação com 0 ${nativeSymbol} para ${describeActor(decoded.targetContract, locale)}.`;
      case 'PERSONAL_SIGN':
        return `Você está assinando uma mensagem de texto legível para comprovar posse da carteira (geralmente login). Não move tokens diretamente on-chain.`;
      case 'RAW_ETH_SIGN':
        return `PERIGO: Você está assinando um hash bruto e ilegível de 32 bytes (eth_sign) que pode autorizar transações arbitrárias e drenar toda a sua carteira.`;
      case 'TYPED_DATA_GENERIC':
        return `Você está assinando uma mensagem estruturada não reconhecida (${decoded.functionName ?? 'EIP-712'}). Como o esquema não está na base local verificada, confira o site e os campos com atenção.`;
      case 'UNKNOWN_CALLDATA':
      default:
        return `O seletor ${decoded.selector ?? 'desconhecido'} não é verificado; movimentação de tokens, aprovações e mudanças de estado em ${describeActor(decoded.targetContract, locale)}${nativeEthClause ? ` (além do envio de ${nativeEthClause})` : ''} não podem ser determinados.`;
    }
  }

  if (locale === 'es') {
    const expiryClause =
      expiry && expiry !== '—'
        ? expiry === msg.neverExpires
          ? ' sin fecha de expiración'
          : deadlineAlreadyPast
            ? ` (con vencimiento ya pasado: ${expiry})`
            : ` hasta el ${expiry}`
        : '';

    switch (decoded.kind) {
      case 'ERC20_APPROVE':
        if (decoded.amountRaw === '0') {
          return `Estás revocando el permiso de ${actor} para gastar tus ${symbol ?? 'tokens'}.`;
        }
        return decoded.isUnlimited
          ? `Estás dando a ${actor} permiso para retirar TODO tu saldo de ${symbol ?? 'tokens'} (actual y futuro)${expiryClause} sin volver a preguntar.`
          : `Estás autorizando a ${actor} a gastar hasta ${formattedAmt} de tu billetera${expiryClause} sin volver a preguntar.`;
      case 'ERC20_INCREASE_ALLOWANCE':
        return decoded.isUnlimited
          ? `Estás aumentando el límite de gasto de ${actor} a TODO tu saldo de ${symbol ?? 'tokens'} sin nueva confirmación.`
          : `Estás aumentando el límite de gasto de ${actor} en ${formattedAmt} desde tu billetera.`;
      case 'ERC20_DECREASE_ALLOWANCE':
        return `Estás reduciendo el límite de gasto de ${actor} en ${formattedAmt}.`;
      case 'ERC20_TRANSFER':
      case 'ERC20_TRANSFER_FROM':
        return `Estás enviando inmediatamente ${formattedAmt} directamente a ${describeActor(decoded.recipient, locale)}.`;
      case 'NFT_SET_APPROVAL_FOR_ALL':
        return decoded.approved
          ? `Estás dando a ${actor} control total para transferir TODOS tus NFTs de la colección ${shortAddr(decoded.targetContract)} cuando quiera.`
          : `Estás revocando el acceso de ${actor} para transferir tus NFTs de la colección ${shortAddr(decoded.targetContract)}.`;
      case 'NFT_TRANSFER':
        return `Estás transfiriendo el NFT #${decoded.amountRaw ?? '?'} directamente a ${describeActor(decoded.recipient, locale)}.`;
      case 'PERMIT2_SINGLE': {
        const sigText = decoded.sigDeadline ? formatDeadline(decoded.sigDeadline, locale) : null;
        const allowExp = formatPermit2Expiration(decoded.deadline, locale);
        return decoded.isUnlimited
          ? `Esta firma Permit2 puede otorgar a ${actor} permiso ILIMITADO sobre tus ${symbol ?? 'tokens'}${allowExp && allowExp !== '—' ? ` (vencimiento del permiso: ${allowExp})` : ''}${sigText && sigText !== '—' ? `, enviable hasta ${sigText}` : ''}.`
          : `Esta firma Permit2 puede autorizar a ${actor} a retirar hasta ${formattedAmt}${allowExp && allowExp !== '—' ? ` (vencimiento del permiso: ${allowExp})` : ''}${sigText && sigText !== '—' ? `, enviable hasta ${sigText}` : ''}.`;
      }
      case 'PERMIT2_TRANSFER_FROM': {
        const sigText = (decoded.sigDeadline ?? decoded.deadline)
          ? formatDeadline(decoded.sigDeadline ?? decoded.deadline, locale)
          : null;
        return `Esta firma Permit2 (SignatureTransfer) puede autorizar a ${actor} a mover hasta ${formattedAmt} una sola vez por nonce (no otorga permiso continuo)${sigText && sigText !== '—' ? `, enviable hasta ${sigText}` : ''}.`;
      }
      case 'SEAPORT_ORDER':
        if (decoded.seaportDetails?.zeroConsiderationToOfferer) {
          return `PELIGRO: Estás ofreciendo ${decoded.seaportDetails.offerCount} activo(s) en una orden Seaport que paga 0 de vuelta a tu billetera — coincide con un robo phishing de NFT.`;
        }
        return `Estás firmando una orden off-chain ofreciendo ${decoded.seaportDetails?.offerCount ?? 'tus'} activo(s) por ${decoded.seaportDetails?.considerationCount ?? 'elementos'} de contraprestación. Verifica el pago que recibes.`;
      case 'BLUR_ORDER':
        if (decoded.functionName === 'Blur.BulkOrderRoot') {
          return `Estás firmando una raíz Merkle masiva de Blur que autoriza múltiples listados de NFTs a la vez. Los precios individuales están ocultos dentro del hash.`;
        }
        if (decoded.approved) {
          return `PELIGRO: Estás firmando una orden de venta Blur listando tu NFT de ${shortAddr(decoded.tokenAddress)} por 0 (o polvo) — un atacante puede llevárselo gratis.`;
        }
        return `Estás firmando una orden off-chain de Blur en la colección ${shortAddr(decoded.tokenAddress)}. Verifica el precio y el tipo de orden.`;
      case 'COW_ORDER':
        if (decoded.cowOrderDetails?.zeroBuyAmount) {
          return `PELIGRO: Estás firmando una orden CoW Swap vendiendo ${formattedAmt} a cambio de 0 retorno — tus tokens pueden vaciarse gratis.`;
        }
        if (decoded.cowOrderDetails?.thirdPartyReceiver) {
          return `ADVERTENCIA: Estás firmando una orden CoW Swap vendiendo ${formattedAmt} por al menos ${formatCowBuyAmount()}, pero enviando los tokens recibidos a otra billetera (${shortAddr(decoded.cowOrderDetails.receiver)}).`;
        }
        return `Estás firmando una orden de swap sin gas en CoW Protocol vendiendo ${formattedAmt} por al menos ${formatCowBuyAmount()}${expiryClause}.`;
      case 'EIP7702_AUTHORIZATION':
        return `PELIGRO: Estás delegando ejecución de contrato inteligente (EIP-7702) directamente sobre tu billetera personal hacia ${actor}${decoded.eip7702Details?.hasCrossChainWildcard ? ' en TODAS las redes EVM (chainId = 0)' : ''}.`;
      case 'SOURCIFY_DECODED':
        return `Estás llamando a la función verificada ${decoded.functionName ?? 'desconocida'} en ${
          decoded.contractName
            ? `${decoded.contractName} (${shortAddr(decoded.targetContract)})`
            : describeActor(decoded.targetContract, locale)
        }${nativeEthClause ? ` y enviando ${nativeEthClause} desde tu billetera` : ''}. Revisa los parámetros decodificados abajo antes de firmar.`;
      case 'MULTICALL':
        return `Estás ejecutando un lote agrupado de ${decoded.subActions?.length ?? 'múltiples'} operaciones en una sola transacción. Revisa cada paso, activo y alcance de permiso abajo.`;
      case 'CONTRACT_DEPLOYMENT':
        return `Estás desplegando un nuevo contrato inteligente en la blockchain (${decoded.bytecodeBytes ?? 0} bytes de bytecode)${nativeEthClause ? ` enviando ${nativeEthClause}` : ''}. El bytecode de creación no se audita estáticamente.`;
      case 'PROTOCOL_CALL': {
        if (
          decoded.functionName?.startsWith('UniversalRouter.execute') &&
          decoded.minOutputRaw !== undefined
        ) {
          const outKnown = decoded.minOutputIsNative
            ? null
            : lookupKnownContract(decoded.outputTokenAddress, decoded.bridgeDetails ? decoded.bridgeDetails.destinationChainId : onChain.chainId);
          const minHuman = decoded.minOutputIsNative
            ? formatTokenAmount(decoded.minOutputRaw, 18, nativeSymbol, false, false, locale)
            : formatTokenAmount(
                decoded.minOutputRaw,
                outKnown?.decimals,
                outKnown?.symbol ?? shortAddr(decoded.outputTokenAddress),
                false,
                false,
                locale,
              );
          const inputPart = nativeEthClause
            ? ` enviando ${nativeEthClause}`
            : '';
          return `Estás ejecutando un swap en Uniswap Universal Router${inputPart} con salida mínima declarada de ${minHuman} (sin simular; las tarifas de red aplican aparte).`;
        }
        return `${decoded.summary}${nativeEthClause ? ` (enviando ${nativeEthClause})` : ''}. Revisa los importes y el destinatario abajo.`;
      }
      case 'NATIVE_TRANSFER':
        return decoded.amountRaw && decoded.amountRaw !== '0'
          ? `Estás enviando ${formatTokenAmount(decoded.amountRaw, 18, nativeSymbol, false, false, locale)} directamente a ${describeActor(decoded.recipient, locale)}.`
          : `Estás enviando una transacción con 0 ${nativeSymbol} a ${describeActor(decoded.targetContract, locale)}.`;
      case 'PERSONAL_SIGN':
        return `Estás firmando un mensaje de texto legible para demostrar propiedad de la billetera (usualmente inicio de sesión). No mueve tokens directamente on-chain.`;
      case 'RAW_ETH_SIGN':
        return `PELIGRO: Estás firmando un hash sin formato de 32 bytes (eth_sign) que puede autorizar transacciones arbitrarias y vaciar toda tu billetera.`;
      case 'TYPED_DATA_GENERIC':
        return `Estás firmando un mensaje estructurado no reconocido (${decoded.functionName ?? 'EIP-712'}). Como su esquema no está en el conjunto local verificado, revisa el sitio y los campos con cuidado.`;
      case 'UNKNOWN_CALLDATA':
      default:
        return `El selector ${decoded.selector ?? 'desconocido'} no está verificado; el movimiento de tokens, aprobaciones y cambios de estado en ${describeActor(decoded.targetContract, locale)}${nativeEthClause ? ` (junto al envío de ${nativeEthClause})` : ''} no pueden determinarse.`;
    }
  }

  // English ('en')
  const expiryClause =
    expiry && expiry !== '—'
      ? expiry === msg.neverExpires
        ? ' with no expiration date'
        : deadlineAlreadyPast
          ? ` (with an ALREADY EXPIRED deadline: ${expiry})`
          : ` until ${expiry}`
      : '';

  switch (decoded.kind) {
    case 'ERC20_APPROVE':
      if (decoded.amountRaw === '0') {
        return `You are revoking ${actor}'s permission to spend your ${symbol ?? 'tokens'}.`;
      }
      return decoded.isUnlimited
        ? `You are giving ${actor} permission to take your ENTIRE ${symbol ?? 'token'} balance (now and in the future)${expiryClause} without asking again.`
        : `You are allowing ${actor} to spend up to ${formattedAmt} from your wallet${expiryClause} without asking again.`;

    case 'ERC20_INCREASE_ALLOWANCE':
      return decoded.isUnlimited
        ? `You are increasing ${actor}'s spending limit to your ENTIRE ${symbol ?? 'token'} balance without asking again.`
        : `You are increasing ${actor}'s spending allowance by ${formattedAmt} from your wallet.`;

    case 'ERC20_DECREASE_ALLOWANCE':
      return `You are reducing ${actor}'s token spending allowance by ${formattedAmt}.`;

    case 'ERC20_TRANSFER':
    case 'ERC20_TRANSFER_FROM':
      return `You are immediately sending ${formattedAmt} directly to ${describeActor(decoded.recipient, locale)}.`;

    case 'NFT_SET_APPROVAL_FOR_ALL':
      return decoded.approved
        ? `You are giving ${actor} full control to transfer ALL of your NFTs in collection ${shortAddr(decoded.targetContract)} whenever they want.`
        : `You are revoking ${actor}'s access to transfer your NFTs in collection ${shortAddr(decoded.targetContract)}.`;

    case 'NFT_TRANSFER':
      return `You are transferring NFT #${decoded.amountRaw ?? '?'} directly to ${describeActor(decoded.recipient, locale)}.`;

    case 'PERMIT2_SINGLE': {
      const sigText = decoded.sigDeadline ? formatDeadline(decoded.sigDeadline, locale) : null;
      const allowExp = formatPermit2Expiration(decoded.deadline, locale);
      const allowExpLabel =
        allowExp && allowExp !== '—'
          ? allowExp === msg.neverExpires ? ' with no expiration date' : deadlineAlreadyPast && decoded.deadline !== '0'
            ? ` (allowance ALREADY EXPIRED: ${allowExp})`
            : ` (allowance expiration: ${allowExp})`
          : '';
      return decoded.isUnlimited
        ? `This Permit2 signature can grant ${actor} UNLIMITED allowance on your ${symbol ?? 'tokens'}${allowExpLabel}${sigText && sigText !== '—' ? `, submittable until ${sigText}` : ''}.`
        : `This Permit2 signature can authorize ${actor} to pull up to ${formattedAmt}${allowExpLabel}${sigText && sigText !== '—' ? `, submittable until ${sigText}` : ''}.`;
    }


    case 'PERMIT2_TRANSFER_FROM': {
      const sigText = (decoded.sigDeadline ?? decoded.deadline)
        ? formatDeadline(decoded.sigDeadline ?? decoded.deadline, locale)
        : null;
      return `This one-time Permit2 SignatureTransfer authorizes ${actor} to pull ${formattedAmt} using a single-use nonce (not an ongoing standing allowance)${sigText && sigText !== '—' ? `, submittable until ${sigText}` : ''}.`;
    }

    case 'SEAPORT_ORDER':
      if (decoded.seaportDetails?.zeroConsiderationToOfferer) {
        return `DANGER: You are offering ${decoded.seaportDetails.offerCount} asset(s) in a Seaport order that pays 0 back to your wallet — this matches a zero-price NFT phishing drain.`;
      }
      return `You are signing an off-chain marketplace order offering ${decoded.seaportDetails?.offerCount ?? 'your'} asset(s) for ${decoded.seaportDetails?.considerationCount ?? 'specified'} consideration item(s). Verify the payment returning to your wallet.`;

    case 'BLUR_ORDER':
      if (decoded.functionName === 'Blur.BulkOrderRoot') {
        return `You are signing a Blur bulk Merkle root authorizing multiple NFT listings at once. Individual NFT prices are hidden inside the root hash and cannot be verified here.`;
      }
      if (decoded.approved) {
        return `DANGER: You are signing a Blur sell order listing your NFT from ${shortAddr(decoded.tokenAddress)} for 0 (or dust) — an attacker can sweep it virtually for free.`;
      }
      return `You are signing an off-chain Blur marketplace order on collection ${shortAddr(decoded.tokenAddress)}. Verify the price and order side carefully.`;

    case 'COW_ORDER':
      if (decoded.cowOrderDetails?.zeroBuyAmount) {
        return `DANGER: You are signing a CoW Swap order selling ${formattedAmt} for 0 output — an attacker or solver can sweep your tokens for free.`;
      }
      if (decoded.cowOrderDetails?.thirdPartyReceiver) {
        return `WARNING: You are signing a CoW Swap order selling ${formattedAmt} for at least ${formatCowBuyAmount()}, but routing the received tokens to third-party wallet ${shortAddr(decoded.cowOrderDetails.receiver)}.`;
      }
      return `You are signing a gasless CoW Protocol swap order selling ${formattedAmt} for at least ${formatCowBuyAmount()}${expiryClause}.`;

    case 'EIP7702_AUTHORIZATION':
      return `DANGER: You are delegating smart-contract code execution (EIP-7702) directly onto your personal wallet address to ${actor}${decoded.eip7702Details?.hasCrossChainWildcard ? ' across ALL EVM chains (chainId = 0)' : ''} — granting full authority over your wallet assets.`;

    case 'SOURCIFY_DECODED':
      return `You are calling verified function ${decoded.functionName ?? 'unknown'} on ${
        decoded.contractName
          ? `${decoded.contractName} (${shortAddr(decoded.targetContract)})`
          : describeActor(decoded.targetContract, locale)
      }${nativeEthClause ? ` and sending ${nativeEthClause} from your wallet` : ''}. Review the decoded parameters below before signing.`;

    case 'MULTICALL':
      return `You are executing a bundled batch of ${decoded.subActions?.length ?? 'multiple'} operations in a single transaction. Review each step, asset, and permission scope below.`;

    case 'CONTRACT_DEPLOYMENT':
      return `You are deploying a new smart contract to the blockchain (${decoded.bytecodeBytes ?? 0} bytes initcode)${nativeEthClause ? ` while attaching ${nativeEthClause}` : ''}. Constructor bytecode is not simulated or audited statically.`;

    case 'PROTOCOL_CALL': {
      if (
        decoded.functionName?.startsWith('UniversalRouter.execute') &&
        decoded.minOutputRaw !== undefined
      ) {
        const outKnown = decoded.minOutputIsNative
          ? null
          : lookupKnownContract(decoded.outputTokenAddress, decoded.bridgeDetails ? decoded.bridgeDetails.destinationChainId : onChain.chainId);
        const minHuman = decoded.minOutputIsNative
          ? formatTokenAmount(decoded.minOutputRaw, 18, nativeSymbol, false, false, locale)
          : formatTokenAmount(
              decoded.minOutputRaw,
              outKnown?.decimals,
              outKnown?.symbol ?? shortAddr(decoded.outputTokenAddress),
              false,
              false,
              locale,
            );
        const inputPart = nativeEthClause
          ? ` sending ${nativeEthClause}`
          : '';
        return `You are executing a Uniswap Universal Router swap${inputPart} with a declared minimum output of ${minHuman} (not simulated; gas fees apply separately).`;
      }
      return `${decoded.summary}${nativeEthClause ? ` (attaching ${nativeEthClause})` : ''}. Verify tokens, amounts, and recipient below before signing.`;
    }

    case 'NATIVE_TRANSFER':
      return decoded.amountRaw && decoded.amountRaw !== '0'
        ? `You are sending ${formatTokenAmount(decoded.amountRaw, 18, nativeSymbol, false, false, locale)} directly to ${describeActor(decoded.recipient, locale)}.`
        : `You are sending a 0 ${nativeSymbol} transaction to ${describeActor(decoded.targetContract, locale)}.`;

    case 'PERSONAL_SIGN':
      return `You are signing a readable text message to prove wallet ownership (typically for logging in). It cannot directly move tokens on-chain unless it matches a protocol order.`;

    case 'RAW_ETH_SIGN':
      return `DANGER: You are signing a raw, unreadable 32-byte hash (eth_sign) that can authorize arbitrary transactions and completely drain your wallet.`;

    case 'TYPED_DATA_GENERIC':
      return `You are signing an unrecognized structured message (${decoded.functionName ?? 'EIP-712'}). Because its schema is not in the local verified set, verify the website and fields carefully.`;

    case 'UNKNOWN_CALLDATA':
    default:
      return `Selector ${decoded.selector ?? '(none)'} is unverified; token movement, approvals, and state changes on ${describeActor(decoded.targetContract, locale)}${nativeEthClause ? ` (alongside sending ${nativeEthClause})` : ''} cannot be determined.`;
  }
}

export function formatNetworkName(chainIdHex?: string, chainIdNum?: number): string {
  return formatNetworkDisplayName(chainIdHex, chainIdNum);
}

export function extractDisplayAccount(
  request: InspectionRequest,
  decoded: DecodedAction,
): string | undefined {
  if (decoded.owner && /^0x[0-9a-fA-F]{40}$/.test(decoded.owner)) {
    return decoded.owner;
  }
  const first = request.params[0];
  if (first && typeof first === 'object' && !Array.isArray(first)) {
    const obj = first as Record<string, unknown>;
    if (typeof obj.from === 'string' && /^0x[0-9a-fA-F]{40}$/.test(obj.from)) {
      return obj.from;
    }
  }
  for (const param of request.params) {
    if (typeof param === 'string' && /^0x[0-9a-fA-F]{40}$/.test(param)) {
      return param;
    }
  }
  if (request.account && /^0x[0-9a-fA-F]{40}$/.test(request.account)) {
    return request.account;
  }
  return undefined;
}

function collectNestedActions(action: DecodedAction): DecodedAction[] {
  const out: DecodedAction[] = [];
  if (action.subActions) {
    for (const sub of action.subActions) {
      out.push(sub, ...collectNestedActions(sub));
    }
  }
  return out;
}

export interface FocalMeasureInfo {
  label: string;
  value: string;
  primaryValue?: string;
  secondaryValue?: string;
  secondaryTone?: 'muted' | 'danger';
  elevatedSpender?: string;
  elevatedToken?: string;
}

/**
 * Resolves the single primary focal measure for the Optical Precision pod.
 * For batches (MULTICALL / wallet_sendCalls / PERMIT2_BATCH), elevates the highest-impact
 * nested consequence first (e.g., Unlimited USDC approval) ahead of secondary metadata.
 */
export function resolveFocalMeasure(
  result: InspectionResult,
  locale: Locale = 'en',
): FocalMeasureInfo {
  const { decoded, onChain } = result;
  const msg = getMessages(locale);
  const chainId = onChain.chainId;
  const nativeSymbol = getNativeCurrencySymbol(chainId);

  const isNativeTransfer = decoded.kind === 'NATIVE_TRANSFER';
  const directAmount = formatTokenAmount(
    decoded.amountRaw,
    isNativeTransfer ? 18 : onChain.tokenDecimals,
    isNativeTransfer ? nativeSymbol : onChain.tokenSymbol,
    decoded.isUnlimited,
    false,
    locale,
  );
  const nativeAttached =
    decoded.nativeValueRaw && decoded.nativeValueRaw !== '0'
      ? formatTokenAmount(decoded.nativeValueRaw, 18, nativeSymbol, false, false, locale)
      : null;

  // 1. Batch / Multicall: Elevate greatest nested consequence first
  if (decoded.kind === 'MULTICALL' || decoded.kind === 'PERMIT2_BATCH' || batchTransfer(decoded)) {
    const nested = collectNestedActions(decoded);
    const eip7702 = nested.find((a) => a.kind === 'EIP7702_AUTHORIZATION');
    if (eip7702) {
      return {
        label: msg.focalLabelBatch,
        value: msg.focalEip7702Delegation,
        elevatedSpender: eip7702.eip7702Details?.delegates[0] ?? eip7702.targetContract,
      };
    }

    const unlimitedSub = nested.find(a => a.isUnlimited && a.kind === 'ERC20_APPROVE' &&
      a.allowanceScope !== 'time_bounded_permit2') ?? nested.find(a => a.isUnlimited && a.kind !== 'PERMIT2_BATCH');
    if (unlimitedSub) {
      if (unlimitedSub.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
        return {
          label: msg.focalLabelBatch,
          value: msg.focalNftAllAccess,
          elevatedSpender: unlimitedSub.spender,
          elevatedToken: unlimitedSub.targetContract,
        };
      }
      const subKnown = lookupKnownContract(
        unlimitedSub.tokenAddress ?? unlimitedSub.targetContract,
        chainId,
      );
      const sym = subKnown?.symbol ?? shortAddr(unlimitedSub.tokenAddress);
      return {
        label: msg.focalLabelBatch,
        value: formatTokenAmount(unlimitedSub.amountRaw, subKnown?.decimals, sym, true, false, locale),
        secondaryValue: `${(decoded.subActions?.length ?? nested.length) || 0} ops`,
        elevatedSpender: unlimitedSub.spender,
        elevatedToken: unlimitedSub.tokenAddress ?? unlimitedSub.targetContract,
      };
    }

    const amounts = nested.filter(a => a.amountRaw && /^[0-9]+$/.test(a.amountRaw) && a.amountRaw !== '0');
    const grants = amounts.filter(a => a.kind === 'ERC20_APPROVE' || a.kind === 'PERMIT2_SINGLE' || a.kind === 'ERC20_INCREASE_ALLOWANCE');
    // Raw quantities are comparable only for the same asset.
    const amountSub = grants.length ? grants.reduce((best, next) =>
      next.tokenAddress?.toLowerCase() === best.tokenAddress?.toLowerCase() &&
      BigInt(next.amountRaw!) > BigInt(best.amountRaw!) ? next : best) : amounts[0];
    if (amountSub) {
      const subKnown = lookupKnownContract(
        amountSub.tokenAddress ?? amountSub.targetContract,
        chainId,
      );
      return {
        label: msg.focalLabelBatch,
        value: formatTokenAmount(
          amountSub.amountRaw,
          amountSub.kind === 'NATIVE_TRANSFER' ? 18 : subKnown?.decimals,
          amountSub.kind === 'NATIVE_TRANSFER'
            ? nativeSymbol
            : subKnown?.symbol,
          false,
          false,
          locale,
        ),
        secondaryValue: `${(decoded.subActions?.length ?? nested.length) || 0} ops`,
        elevatedSpender: amountSub.spender ?? amountSub.recipient,
        elevatedToken: amountSub.tokenAddress ?? amountSub.targetContract,
      };
    }

    return {
      label: msg.focalLabelBatch,
      value: `${nested.length || (decoded.subActions?.length ?? 0)} ops`,
    };
  }

  // 2. Direct token approval / Permit / Permit2
  if (
    decoded.kind === 'ERC20_APPROVE' ||
    decoded.kind === 'ERC20_INCREASE_ALLOWANCE' ||
    decoded.kind === 'ERC20_DECREASE_ALLOWANCE' ||
    decoded.kind === 'EIP2612_PERMIT' ||
    decoded.kind === 'PERMIT2_SINGLE' ||
    decoded.kind === 'PERMIT2_TRANSFER_FROM'
  ) {
    return {
      label: msg.focalLabelLimit,
      value: directAmount !== '—' ? directAmount : (nativeAttached ?? msg.focalUnknownEffect),
    };
  }

  if (decoded.kind === 'CONTRACT_DEPLOYMENT') {
    const primary = nativeAttached ?? `0 ${nativeSymbol}`;
    const bytecodeNote = `${decoded.bytecodeBytes ?? 0}B CREATE`;
    return {
      label: nativeAttached ? msg.focalLabelValueSent : msg.focalLabelEffect,
      value: nativeAttached ? `${nativeAttached} · ${bytecodeNote}` : bytecodeNote,
      primaryValue: nativeAttached ? primary : bytecodeNote,
      secondaryValue: nativeAttached ? bytecodeNote : undefined,
    };
  }

  if (decoded.kind === 'PROTOCOL_CALL') {
    const exact = decoded.subActions?.some(a=>a.functionName?.includes('_EXACT_OUT') ||
      a.subActions?.some(b=>b.functionName?.includes('_EXACT_OUT'))) && !decoded.subActions.some(a=>a.functionName==='UNWRAP_WETH');
    const minWord = exact ? viewModel(result,locale).t('exact') : locale === 'en' ? 'min' : 'mín.';
    if (nativeAttached) {
      if (decoded.minOutputRaw !== undefined) {
        const outKnown = decoded.minOutputIsNative
          ? null
          : lookupKnownContract(decoded.outputTokenAddress, decoded.bridgeDetails ? decoded.bridgeDetails.destinationChainId : chainId);
        const minHuman = decoded.minOutputIsNative
          ? formatTokenAmount(decoded.minOutputRaw, 18, nativeSymbol, false, false, locale)
          : formatTokenAmount(
              decoded.minOutputRaw,
              outKnown?.decimals,
              outKnown?.symbol ?? shortAddr(decoded.outputTokenAddress),
              false,
              false,
              locale,
            );
        return {
          label: msg.focalLabelValueSent,
          value: `${nativeAttached} → ${minWord} ${minHuman}`,
          primaryValue: nativeAttached,
          secondaryValue: `→ ${minWord} ${minHuman}`,
        };
      }
      const unverifiedOutput = Boolean(
        decoded.functionName?.startsWith('UniversalRouter.execute') ||
          decoded.unsupportedCommands?.length,
      );
      return {
        label: msg.focalLabelValueSent,
        value: unverifiedOutput
          ? `${nativeAttached} · ${msg.focalOutputUnverified}`
          : nativeAttached,
        primaryValue: nativeAttached,
        secondaryValue: unverifiedOutput ? msg.focalOutputUnverified : undefined,
      };
    }
    if (directAmount !== '—') {
      return {
        label: exact ? viewModel(result,locale).t('max') : msg.focalLabelAmount,
        value: directAmount,
        primaryValue: directAmount,
      };
    }
    const zeroNative = `0 ${nativeSymbol}`;
    return {
      label: msg.focalLabelValueSent,
      value: zeroNative,
      primaryValue: zeroNative,
      secondaryValue: decoded.protocolName ?? undefined,
    };
  }

  // 3. Direct asset transfers & CoW orders
  if (
    decoded.kind === 'NATIVE_TRANSFER' ||
    decoded.kind === 'ERC20_TRANSFER' ||
    decoded.kind === 'ERC20_TRANSFER_FROM' ||
    decoded.kind === 'COW_ORDER'
  ) {
    return {
      label: msg.focalLabelTransfer,
      value: directAmount !== '—' ? directAmount : `0 ${nativeSymbol}`,
    };
  }

  if (decoded.kind === 'NFT_SET_APPROVAL_FOR_ALL') {
    return {
      label: msg.focalLabelLimit,
      value: decoded.approved ? msg.focalNftAllAccess : '0 NFTs',
    };
  }

  if (decoded.kind === 'NFT_TRANSFER') {
    return {
      label: msg.focalLabelTransfer,
      value: `NFT #${decoded.amountRaw ?? '?'}`,
    };
  }

  if (decoded.kind === 'EIP7702_AUTHORIZATION') {
    return {
      label: msg.focalLabelEffect,
      value: msg.focalEip7702Delegation,
    };
  }

  if (decoded.kind === 'RAW_ETH_SIGN') {
    return {
      label: msg.focalLabelEffect,
      value: msg.focalBlindHash,
    };
  }

  if (decoded.kind === 'SEAPORT_ORDER' && decoded.seaportDetails) {
    return {
      label: msg.focalLabelEffect,
      value: decoded.seaportDetails.zeroConsiderationToOfferer
        ? msg.seaportZeroBadge(decoded.seaportDetails.offerCount)
        : msg.seaportPaidBadge(
            decoded.seaportDetails.offerCount,
            decoded.seaportDetails.offererConsiderationCount,
          ),
    };
  }

  if (decoded.kind === 'SOURCIFY_DECODED') {
    const fnLabel = `${(decoded.functionName ?? 'call').split('(')[0]}()`;
    return {
      label: nativeAttached ? msg.focalLabelValueSent : msg.focalLabelEffect,
      value: nativeAttached ? `${nativeAttached} · ${fnLabel}` : fnLabel,
      primaryValue: nativeAttached ?? `0 ${nativeSymbol}`,
      secondaryValue: nativeAttached ? msg.focalOutputUnverified : fnLabel,
    };
  }

  if (decoded.kind === 'PERSONAL_SIGN') {
    return {
      label: msg.focalLabelEffect,
      value: 'personal_sign',
    };
  }

  // 4. Unanalyzed / Opaque calldata / Generic EIP-712
  return {
    label: nativeAttached ? msg.focalLabelValueSent : msg.focalLabelEffect,
    value: nativeAttached ? `${nativeAttached} + ${msg.focalUnknownEffect}` : msg.focalUnknownEffect,
    primaryValue: nativeAttached ?? msg.focalUnknownEffect,
    secondaryValue: nativeAttached ? msg.focalUnknownEffect : undefined,
  };
}

/**
 * Generates a concise 1-sentence intent/limitation lead for Progressive Disclosure
 * without repeating exact token/currency amounts already emphasized in the focal pod.
 * Always preserves explicit critical/malicious warnings untouched.
 */
export function buildCompactReviewLead(
  result: InspectionResult,
  locale: Locale = 'en',
): string {
  const { decoded, verdict } = result;
  if (decoded.orderDetails || isRevoke(decoded) || batchTransfer(decoded) || decoded.functionName === 'stETH.submit(address)')
    return buildPlainEnglishSummary(result,locale);

  if (
    verdict === 'KNOWN_MALICIOUS' ||
    result.findings.some((f) => f.severity === 'CRITICAL')
  ) {
    return buildPlainEnglishSummary(result, locale);
  }

  if (decoded.kind === 'MULTICALL') {
    const actions = collectNestedActions(decoded);
    const grants = actions.filter(s => s.amountRaw !== '0' &&
      ['ERC20_APPROVE', 'ERC20_INCREASE_ALLOWANCE', 'PERMIT2_SINGLE'].includes(s.kind));
    const scope = grants.map(action => localizeActionSummary(action, locale,
      addr => lookupKnownContract(addr, result.onChain.chainId))).join('. ');
    const limitation = routeLimitations(decoded, locale);
    const model = viewModel(result,locale);
    const swaps = actions.map(a=>tradeFacts(model,a)).filter(Boolean);
    if (scope || limitation || swaps.length) return [scope && scope + '.', ...swaps.filter(s=>!limitation || !s.includes(model.t('unknown'))), limitation].filter(Boolean).join(' ');
    return buildPlainEnglishSummary(result, locale);
  }

  if (decoded.kind === 'PROTOCOL_CALL' && decoded.bridgeDetails) {
    const destKnown = decoded.bridgeDetails.destinationKnown && decoded.bridgeDetails.destinationChainId;
    const destName = destKnown
      ? formatNetworkDisplayName(undefined, decoded.bridgeDetails.destinationChainId)
      : null;
    if (locale === 'pt-BR') {
      return destName
        ? `Inicia depósito cross-chain para ${destName}. A liquidação e entrega final na rede de destino não são verificadas nem simuladas.`
        : 'Inicia chamada de ponte cross-chain, mas a rede de destino e a entrega final não puderam ser verificadas estaticamente.';
    }
    if (locale === 'es') {
      return destName
        ? `Inicia depósito cross-chain hacia ${destName}. La liquidación y entrega final en la red destino no se verifican ni simulan.`
        : 'Inicia llamada de puente cross-chain, pero la red destino y la entrega final no pudieron verificarse estáticamente.';
    }
    return destName
      ? `Initiates a cross-chain bridge deposit toward ${destName}. Destination settlement and final delivery are not verified or simulated.`
      : 'Initiates a bridge call, but the destination chain and final settlement could not be statically verified.';
  }

  if (decoded.kind === 'PROTOCOL_CALL' && decoded.functionName?.startsWith('UniversalRouter.execute')) {
    const limits = routeLimitations(decoded, locale);
    if (limits) return limits;
    const trade = tradeFacts(viewModel(result,locale),decoded);
    const scope=locale==='pt-BR'?'Parâmetros da troca lidos localmente. O resultado final não foi simulado.' :
      locale==='es'?'Parámetros del swap leídos localmente. El resultado final no fue simulado.' :
      'Declared swap parameters were checked locally. The final swap outcome was not simulated.';
    return [trade,scope].filter(Boolean).join('. ');
  }

  if (
    decoded.kind === 'PROTOCOL_CALL' &&
    result.findings.some((f) => f.id === 'PARTIAL_PROTOCOL_DECODE')
  ) {
    if (locale === 'pt-BR') {
      return 'Análise parcial — chamada externa verificada estaticamente; execução interna e saldos finais não são simulados.';
    }
    if (locale === 'es') {
      return 'Análisis parcial — llamada externa verificada estáticamente; la ejecución interna y los saldos finales no se simulan.';
    }
    return 'Partial analysis — outer protocol call verified statically; internal execution and final balances are not simulated.';
  }

  if (decoded.kind === 'ERC20_APPROVE' && decoded.amountRaw === '0') {
    if (locale === 'pt-BR') return 'Redefine a permissão de gasto deste endereço para zero on-chain.';
    if (locale === 'es') return 'Restablece a cero el permiso de gasto de esta dirección on-chain.';
    return 'Resets this spender allowance to zero on-chain.';
  }

  if (
    (decoded.kind === 'ERC20_APPROVE' || decoded.kind === 'ERC20_INCREASE_ALLOWANCE') &&
    decoded.allowanceScope !== 'time_bounded_permit2' &&
    !decoded.isUnlimited
  ) {
    if (locale === 'pt-BR') return 'Limita quanto este endereço pode movimentar da sua carteira sem nova confirmação.';
    if (locale === 'es') return 'Limita cuánto puede mover esta dirección de tu billetera sin pedir confirmación adicional.';
    return 'Caps how much this spender can pull from your wallet without asking again.';
  }

  if (decoded.kind === 'NATIVE_TRANSFER' || decoded.kind === 'ERC20_TRANSFER') {
    if (locale === 'pt-BR') return 'Transferência direta de ativos ao destinatário; não cria permissão contínua de gasto.';
    if (locale === 'es') return 'Transferencia directa de activos al destinatario; no otorga permisos continuos de gasto.';
    return 'Direct asset transfer to recipient; grants no ongoing spending allowance.';
  }

  return buildPlainEnglishSummary(result, locale);
}
