import { formatUnits } from 'viem';
import { shortAddr } from './decoders/calldata';
import { getMessages } from './i18n';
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
      const clean = addThousandsSeparators(formatted);
      const base = `${clean}${symbol ? ` ${symbol}` : ''}`;
      return includeRaw ? `${base} (raw: ${raw})` : base;
    } catch {
      return raw;
    }
  }
  return `${raw} ${msg.rawUnitsWord}`;
}

function addThousandsSeparators(numStr: string): string {
  const [intPart, fracPart] = numStr.split('.');
  const formattedInt = intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  if (!fracPart) return formattedInt;

  // Never silently truncate non-zero micro-amounts (< 0.000001) down to "0"
  let sliceLen = 6;
  if (intPart === '0' && /^0{4,}/.test(fracPart)) {
    const firstNonZero = fracPart.search(/[1-9]/);
    if (firstNonZero !== -1) {
      sliceLen = Math.min(fracPart.length, firstNonZero + 4);
    }
  }

  const trimmedFrac = fracPart.slice(0, sliceLen).replace(/0+$/, '');
  return trimmedFrac ? `${formattedInt}.${trimmedFrac}` : formattedInt;
}

const YEAR_2100_UNIX_SECONDS = 4102444800n;

export function parseDeadlineEpochSeconds(deadline?: string): bigint | null {
  if (!deadline || !deadline.trim()) return null;
  try {
    const val = BigInt(deadline.trim());
    if (val <= 0n) return 0n;
    return val > 1_000_000_000_000n && val < 4_102_444_800_000n ? val / 1000n : val;
  } catch {
    return null;
  }
}

export function isDeadlineExpired(deadline?: string, nowMs: number = Date.now()): boolean {
  const seconds = parseDeadlineEpochSeconds(deadline);
  if (seconds === null) return false;
  if (seconds <= 0n) return true;
  if (seconds >= YEAR_2100_UNIX_SECONDS) return false;
  const nowSec = BigInt(Math.floor(nowMs / 1000));
  return seconds < nowSec;
}

export function formatDeadline(
  deadline?: string,
  locale: Locale = 'en',
  nowMs: number = Date.now(),
): string {
  if (!deadline || !deadline.trim()) return '—';
  const msg = getMessages(locale);
  const trimmed = deadline.trim();
  const seconds = parseDeadlineEpochSeconds(trimmed);
  if (seconds === null) return trimmed;
  if (seconds <= 0n) return msg.immediateExpired;
  if (seconds >= YEAR_2100_UNIX_SECONDS) {
    return msg.neverExpires;
  }
  const date = new Date(Number(seconds) * 1000);
  if (Number.isNaN(date.getTime())) return trimmed;
  const intlLocale = locale === 'en' ? 'en-US' : locale;
  const formatted = new Intl.DateTimeFormat(intlLocale, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);

  const expiredTag = locale === 'en' ? 'Expired' : 'Expirado';
  return seconds < BigInt(Math.floor(nowMs / 1000))
    ? `${formatted} (${expiredTag})`
    : formatted;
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

export function buildPlainEnglishSummary(
  result: InspectionResult,
  locale: Locale = 'en',
): string {
  const { decoded, onChain } = result;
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
  const deadlineAlreadyPast = isDeadlineExpired(decoded.deadline);
  const nativeEthClause =
    decoded.nativeValueRaw && decoded.nativeValueRaw !== '0'
      ? formatTokenAmount(decoded.nativeValueRaw, 18, nativeSymbol, false, false, locale)
      : null;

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
      case 'EIP2612_PERMIT':
        return decoded.isUnlimited
          ? `Você está assinando um Permit sem gás que permite a ${actor} gastar TODO o seu saldo de ${symbol ?? 'tokens'}${expiryClause} sem pagar taxa agora.`
          : `Você está assinando um Permit sem gás autorizando ${actor} a gastar até ${formattedAmt} da sua carteira${expiryClause}.`;
      case 'PERMIT2_SINGLE':
        return decoded.isUnlimited
          ? `Você está assinando uma aprovação Permit2 sem gás dando a ${actor} acesso ILIMITADO aos seus ${symbol ?? 'tokens'}${expiryClause}.`
          : `Você está assinando uma aprovação Permit2 sem gás autorizando ${actor} a retirar até ${formattedAmt}${expiryClause}.`;
      case 'PERMIT2_BATCH':
        return `Você está assinando uma aprovação Permit2 em lote dando a ${actor} direitos de gasto sobre ${decoded.subActions?.length ?? 'múltiplos'} tokens de uma só vez${expiryClause}.`;
      case 'PERMIT2_TRANSFER_FROM':
        return `Você está autorizando ${actor} a retirar imediatamente ${formattedAmt} da sua carteira via assinatura Permit2 sem gás.`;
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
        return `Você está executando um lote agrupado de ${decoded.subActions?.length ?? 'várias'} operações em uma única transação. Confira cada etapa aninhada em busca de aprovações ocultas.`;
      case 'CONTRACT_DEPLOYMENT':
        return `Você está implantando um novo contrato inteligente on-chain (${decoded.bytecodeBytes ?? 0} bytes de bytecode)${nativeEthClause ? ` enviando ${nativeEthClause}` : ''}. Bytecode de inicialização não é auditado estaticamente.`;
      case 'PROTOCOL_CALL':
        return `${decoded.summary}${nativeEthClause ? ` (enviando ${nativeEthClause})` : ''}. Verifique os valores e o destinatário abaixo.`;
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
      case 'EIP2612_PERMIT':
        return decoded.isUnlimited
          ? `Estás firmando un Permit sin gas que permite a ${actor} gastar TODO tu saldo de ${symbol ?? 'tokens'}${expiryClause} sin pagar gas ahora.`
          : `Estás firmando un Permit sin gas autorizando a ${actor} a gastar hasta ${formattedAmt} de tu billetera${expiryClause}.`;
      case 'PERMIT2_SINGLE':
        return decoded.isUnlimited
          ? `Estás firmando una aprobación Permit2 sin gas dando a ${actor} acceso ILIMITADO a tus ${symbol ?? 'tokens'}${expiryClause}.`
          : `Estás firmando una aprobación Permit2 sin gas permitiendo a ${actor} retirar hasta ${formattedAmt}${expiryClause}.`;
      case 'PERMIT2_BATCH':
        return `Estás firmando una aprobación Permit2 por lotes dando a ${actor} derechos de gasto sobre ${decoded.subActions?.length ?? 'múltiples'} tokens a la vez${expiryClause}.`;
      case 'PERMIT2_TRANSFER_FROM':
        return `Estás autorizando a ${actor} a retirar inmediatamente ${formattedAmt} de tu billetera mediante una firma Permit2 sin gas.`;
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
        return `Estás ejecutando un lote agrupado de ${decoded.subActions?.length ?? 'múltiples'} operaciones en una sola transacción. Revisa cada paso anidado en busca de aprobaciones ocultas.`;
      case 'CONTRACT_DEPLOYMENT':
        return `Estás desplegando un nuevo contrato inteligente en la blockchain (${decoded.bytecodeBytes ?? 0} bytes de bytecode)${nativeEthClause ? ` enviando ${nativeEthClause}` : ''}. El bytecode de creación no se audita estáticamente.`;
      case 'PROTOCOL_CALL':
        return `${decoded.summary}${nativeEthClause ? ` (enviando ${nativeEthClause})` : ''}. Revisa los importes y el destinatario abajo.`;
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

    case 'EIP2612_PERMIT':
      return decoded.isUnlimited
        ? `You are signing a gasless permit that lets ${actor} spend your ENTIRE ${symbol ?? 'token'} balance${expiryClause} without paying gas now.`
        : `You are signing a gasless permit allowing ${actor} to spend up to ${formattedAmt} from your wallet${expiryClause}.`;

    case 'PERMIT2_SINGLE':
      return decoded.isUnlimited
        ? `You are signing a gasless Permit2 approval giving ${actor} UNLIMITED access to pull your ${symbol ?? 'tokens'}${expiryClause}.`
        : `You are signing a gasless Permit2 approval allowing ${actor} to pull up to ${formattedAmt}${expiryClause}.`;

    case 'PERMIT2_BATCH':
      return `You are signing a gasless Permit2 batch approval giving ${actor} spending rights across ${decoded.subActions?.length ?? 'multiple'} tokens at once${expiryClause}.`;

    case 'PERMIT2_TRANSFER_FROM':
      return `You are authorizing ${actor} to immediately pull ${formattedAmt} from your wallet via a gasless Permit2 signature.`;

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
      return `You are executing a bundled batch of ${decoded.subActions?.length ?? 'multiple'} operations in a single transaction. Check every nested step for hidden approvals.`;

    case 'CONTRACT_DEPLOYMENT':
      return `You are deploying a new smart contract to the blockchain (${decoded.bytecodeBytes ?? 0} bytes initcode)${nativeEthClause ? ` while attaching ${nativeEthClause}` : ''}. Constructor bytecode is not simulated or audited statically.`;

    case 'PROTOCOL_CALL':
      return `${decoded.summary}${nativeEthClause ? ` (attaching ${nativeEthClause})` : ''}. Verify tokens, amounts, and recipient below before signing.`;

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
  if (decoded.kind === 'MULTICALL' || decoded.kind === 'PERMIT2_BATCH') {
    const nested = collectNestedActions(decoded);
    const eip7702 = nested.find((a) => a.kind === 'EIP7702_AUTHORIZATION');
    if (eip7702) {
      return {
        label: msg.focalLabelBatch,
        value: msg.focalEip7702Delegation,
        elevatedSpender: eip7702.eip7702Details?.delegates[0] ?? eip7702.targetContract,
      };
    }

    const unlimitedSub = nested.find((a) => a.isUnlimited);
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
      const sym = subKnown?.symbol ?? onChain.tokenSymbol;
      return {
        label: msg.focalLabelBatch,
        value: formatTokenAmount(unlimitedSub.amountRaw, subKnown?.decimals, sym, true, false, locale),
        elevatedSpender: unlimitedSub.spender,
        elevatedToken: unlimitedSub.tokenAddress ?? unlimitedSub.targetContract,
      };
    }

    const amountSub = nested.find((a) => a.amountRaw && a.amountRaw !== '0');
    if (amountSub) {
      const subKnown = lookupKnownContract(
        amountSub.tokenAddress ?? amountSub.targetContract,
        chainId,
      );
      return {
        label: msg.focalLabelBatch,
        value: formatTokenAmount(
          amountSub.amountRaw,
          amountSub.kind === 'NATIVE_TRANSFER' ? 18 : (subKnown?.decimals ?? onChain.tokenDecimals),
          amountSub.kind === 'NATIVE_TRANSFER'
            ? nativeSymbol
            : (subKnown?.symbol ?? onChain.tokenSymbol),
          false,
          false,
          locale,
        ),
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
    return {
      label: msg.focalLabelEffect,
      value: nativeAttached
        ? `${nativeAttached} · ${decoded.bytecodeBytes ?? 0}B CREATE`
        : `${decoded.bytecodeBytes ?? 0}B CREATE`,
    };
  }

  if (decoded.kind === 'PROTOCOL_CALL') {
    const fnLabel = (decoded.functionName ?? 'call').split('(')[0];
    return {
      label: msg.focalLabelEffect,
      value:
        directAmount !== '—'
          ? `${directAmount} · ${fnLabel}()`
          : nativeAttached
            ? `${nativeAttached} · ${fnLabel}()`
            : `${decoded.protocolName ?? fnLabel}`,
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
    return {
      label: msg.focalLabelEffect,
      value: nativeAttached
        ? `${nativeAttached} · ${(decoded.functionName ?? 'call').split('(')[0]}()`
        : `${(decoded.functionName ?? 'call').split('(')[0]}()`,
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
    label: msg.focalLabelEffect,
    value: nativeAttached ? `${nativeAttached} + ${msg.focalUnknownEffect}` : msg.focalUnknownEffect,
  };
}
