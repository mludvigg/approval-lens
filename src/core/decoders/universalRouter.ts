import { decodeV4, deployedWeth } from './v4';
import { encodeAbiParameters, decodeAbiParameters, parseAbiParameters, type Hex } from 'viem';
import type { DecodedAction } from '../types';

const MSG_SENDER_SENTINEL = '0x0000000000000000000000000000000000000001';
const ADDRESS_THIS_SENTINEL = '0x0000000000000000000000000000000000000002';
const ETH_SENTINEL = '0x0000000000000000000000000000000000000000';
const CONTRACT_BALANCE_SENTINEL = 1n << 255n;
const MAX_UINT160 = (1n << 160n) - 1n;
const MAX_COMMANDS_DECODED = 20;

const PARAMS_SWAP_BYTES_6 = parseAbiParameters(
  'address recipient, uint256 amountIn, uint256 amountOutMin, bytes path, bool payerIsUser, uint256[] minHopPriceX36',
);
const PARAMS_SWAP_BYTES_5 = parseAbiParameters(
  'address recipient, uint256 amountIn, uint256 amountOutMin, bytes path, bool payerIsUser',
);
const PARAMS_SWAP_ADDRS_6 = parseAbiParameters(
  'address recipient, uint256 amountIn, uint256 amountOutMin, address[] path, bool payerIsUser, uint256[] minHopPriceX36',
);
const PARAMS_SWAP_ADDRS_5 = parseAbiParameters(
  'address recipient, uint256 amountIn, uint256 amountOutMin, address[] path, bool payerIsUser',
);
const PARAMS_ADDR_UINT = parseAbiParameters('address recipient, uint256 amount');
const PARAMS_TOKEN_ADDR_UINT = parseAbiParameters(
  'address token, address recipient, uint256 amount',
);
const PARAMS_PERMIT2_TRANSFER = parseAbiParameters(
  'address token, address recipient, uint160 amount',
);
const PARAMS_PERMIT2_SINGLE = parseAbiParameters(
  '((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline), bytes signature',
);
const PARAMS_PERMIT2_BATCH = parseAbiParameters(
  '((address token, uint160 amount, uint48 expiration, uint48 nonce)[] details, address spender, uint256 sigDeadline), bytes signature',
);
// Arbitrum Universal Router v2.1.2, Sourcify match 51204064.
// IUniversalRouter.AcrossV4DepositV3Params is a single dynamic tuple.
const ACROSS_INPUT = parseAbiParameters(
  '(address depositor, address recipient, address inputToken, address outputToken, uint256 inputAmount, uint256 outputAmount, uint256 destinationChainId, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message, bool useNative)',
);


export interface UniversalRouterDecodeResult {
  subActions: DecodedAction[];
  commandCount: number;
  unsupportedCommands: string[];
  hasUnsupportedCommand: boolean;
  isPartialDecode: boolean;
  primaryTokenIn?: string;
  primaryAmountInRaw?: string;
  primaryTokenOut?: string;
  primaryMinOutputRaw?: string;
  primaryMinOutputIsNative?: boolean;
  primaryInputIsNative?: boolean;
  primaryRecipient?: string;
}

function shortHexAddr(addr?: string): string {
  if (!addr || addr.length < 10) return addr ?? 'unknown';
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}

function isUnlimitedUint160(val: bigint): boolean {
  return val >= (MAX_UINT160 * 99n) / 100n;
}

function resolveSentinelRecipient(
  rawRecipient: string,
  txOwner?: string,
): { mapped?: string; kind: 'msg_sender' | 'router' | 'explicit' } {
  const lower = rawRecipient.toLowerCase();
  if (lower === MSG_SENDER_SENTINEL) {
    return { mapped: txOwner, kind: 'msg_sender' };
  }
  if (lower === ADDRESS_THIS_SENTINEL) {
    return { mapped: undefined, kind: 'router' };
  }
  return { mapped: rawRecipient, kind: 'explicit' };
}

function formatRecipientNote(
  kind: 'msg_sender' | 'router' | 'explicit',
  mapped?: string,
): string {
  if (kind === 'msg_sender') return 'your wallet';
  if (kind === 'router') return 'Universal Router contract (next swap step)';
  return shortHexAddr(mapped);
}

function extractV3PathTokens(pathHex: string, reverseForExactOut: boolean): {
  tokenIn?: string;
  tokenOut?: string;
} {
  const clean = pathHex.startsWith('0x') ? pathHex.slice(2) : pathHex;
  // Minimum V3 path = 20B token + 3B fee + 20B token = 43 bytes (86 hex chars)
  if (clean.length < 86 || (clean.length - 40) % 46 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return {};
  }
  const firstToken = `0x${clean.slice(0, 40)}`;
  const lastToken = `0x${clean.slice(-40)}`;
  return reverseForExactOut
    ? { tokenIn: lastToken, tokenOut: firstToken }
    : { tokenIn: firstToken, tokenOut: lastToken };
}

// Keep the declared path even for legacy layouts, but don't promote an
// unverified encoding into a route-level bound.
function validV3(input: Hex, modern: boolean): boolean {
  const layouts = modern ? [PARAMS_SWAP_BYTES_5, PARAMS_SWAP_BYTES_6] : [PARAMS_SWAP_BYTES_5];
  return layouts.some(types => {
    try {
      const args = decodeAbiParameters(types, input);
      const hops = (args[3].length - 42) / 46;
      return Number.isInteger(hops) && hops > 0 && (!args[5]?.length || args[5].length === hops)
        && encodeAbiParameters(types, args) === input.toLowerCase();
    } catch { return false; }
  });
}

function decodeSwapInputs(inputHex: Hex, isV3: boolean) {
  if (isV3) {
    try {
      const [recipient, amtA, amtB, path, payerIsUser] = decodeAbiParameters(
        PARAMS_SWAP_BYTES_6,
        inputHex,
      );
      return { recipient, amtA, amtB, pathHex: path, pathAddrs: undefined, payerIsUser };
    } catch {
      const [recipient, amtA, amtB, path, payerIsUser] = decodeAbiParameters(
        PARAMS_SWAP_BYTES_5,
        inputHex,
      );
      return { recipient, amtA, amtB, pathHex: path, pathAddrs: undefined, payerIsUser };
    }
  }
  try {
    const [recipient, amtA, amtB, path, payerIsUser] = decodeAbiParameters(
      PARAMS_SWAP_ADDRS_6,
      inputHex,
    );
    return { recipient, amtA, amtB, pathHex: undefined, pathAddrs: path, payerIsUser };
  } catch {
    const [recipient, amtA, amtB, path, payerIsUser] = decodeAbiParameters(
      PARAMS_SWAP_ADDRS_5,
      inputHex,
    );
    return { recipient, amtA, amtB, pathHex: undefined, pathAddrs: path, payerIsUser };
  }
}

export function decodeUniversalRouterCommands(params: {
  commandsHex: string;
  inputs: readonly string[];
  routerAddress?: string;
  chainId?: number;
  txOwner?: string;
}): UniversalRouterDecodeResult {
  const { commandsHex, inputs, routerAddress, txOwner } = params;
  const cleanCommands = commandsHex.startsWith('0x') ? commandsHex.slice(2) : commandsHex;
  const commandCount =
    cleanCommands.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(cleanCommands)
      ? cleanCommands.length / 2
      : 0;

  const subActions: DecodedAction[] = [];
  const unsupportedCommands: string[] = [];
  let hasUnsupportedCommand = false;
  let primaryTokenIn: string | undefined;
  let primaryAmountInRaw: string | undefined;
  let primaryTokenOut: string | undefined;
  let primaryMinOutputRaw: string | undefined;
  let primaryMinOutputIsNative = false;
  let primaryInputIsNative = false;
  let primaryRecipient: string | undefined;

  if (commandCount === 0 || commandCount !== inputs.length) {
    unsupportedCommands.push('command/input length mismatch');
    return {
      subActions,
      commandCount,
      unsupportedCommands,
      hasUnsupportedCommand: true,
      isPartialDecode: true,
    };
  }

  const limit = Math.min(commandCount, MAX_COMMANDS_DECODED);
  if (commandCount > MAX_COMMANDS_DECODED) {
    hasUnsupportedCommand = true;
    unsupportedCommands.push(`truncated after ${MAX_COMMANDS_DECODED} of ${commandCount} commands`);
  }

  for (let i = 0; i < limit; i += 1) {
    const byteHex = cleanCommands.slice(i * 2, i * 2 + 2);
    const rawByte = Number.parseInt(byteHex, 16);
    const cmdId = rawByte & 0x7f;
    const cmdHex = `0x${cmdId.toString(16).padStart(2, '0')}`;
    const inputHex = (typeof inputs[i] === 'string' ? inputs[i] : '0x') as Hex;

    const start = subActions.length;
    try {
      switch (cmdId) {
        // 0x00 V3_SWAP_EXACT_IN
        case 0x00: {
          const decoded = decodeSwapInputs(inputHex, true);
          const { tokenIn, tokenOut } = extractV3PathTokens(decoded.pathHex ?? '', false);
          const rec = resolveSentinelRecipient(decoded.recipient, txOwner);
          const amtInRaw =
            decoded.amtA === CONTRACT_BALANCE_SENTINEL ? undefined : decoded.amtA.toString();
          const minOutRaw = decoded.amtB.toString();


          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap v3',
            parameterStatus: validV3(inputHex, !!deployedWeth(params.chainId, routerAddress)) ? 'decoded' : 'unverified',
            functionName: 'V3_SWAP_EXACT_IN',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: tokenIn,
            outputTokenAddress: tokenOut,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: amtInRaw,
            minOutputRaw: minOutRaw,
            isPartialDecode: true,
            summary: `Swap exact ${amtInRaw ?? 'router balance'} raw units of ${shortHexAddr(tokenIn)} -> min ${minOutRaw} raw units of ${shortHexAddr(tokenOut)} to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x01 V3_SWAP_EXACT_OUT
        case 0x01: {
          const decoded = decodeSwapInputs(inputHex, true);
          const { tokenIn, tokenOut } = extractV3PathTokens(decoded.pathHex ?? '', true);
          const rec = resolveSentinelRecipient(decoded.recipient, txOwner);
          const exactOutRaw = decoded.amtA.toString();
          const maxInRaw = decoded.amtB.toString();


          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap v3',
            parameterStatus: validV3(inputHex, !!deployedWeth(params.chainId, routerAddress)) ? 'decoded' : 'unverified',
            functionName: 'V3_SWAP_EXACT_OUT',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: tokenIn,
            outputTokenAddress: tokenOut,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: maxInRaw,
            minOutputRaw: exactOutRaw,
            isPartialDecode: true,
            summary: `Swap up to ${maxInRaw} raw units of ${shortHexAddr(tokenIn)} -> exact ${exactOutRaw} raw units of ${shortHexAddr(tokenOut)} to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x08 V2_SWAP_EXACT_IN
        case 0x08: {
          const decoded = decodeSwapInputs(inputHex, false);
          const pathAddrs = decoded.pathAddrs ?? [];
          const tokenIn = pathAddrs[0];
          const tokenOut = pathAddrs[pathAddrs.length - 1];
          const rec = resolveSentinelRecipient(decoded.recipient, txOwner);
          const amtInRaw =
            decoded.amtA === CONTRACT_BALANCE_SENTINEL ? undefined : decoded.amtA.toString();
          const minOutRaw = decoded.amtB.toString();


          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap v2',
            functionName: 'V2_SWAP_EXACT_IN',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: tokenIn,
            outputTokenAddress: tokenOut,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: amtInRaw,
            minOutputRaw: minOutRaw,
            isPartialDecode: true,
            summary: `Swap exact ${amtInRaw ?? 'router balance'} raw units of ${shortHexAddr(tokenIn)} -> min ${minOutRaw} raw units of ${shortHexAddr(tokenOut)} to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x09 V2_SWAP_EXACT_OUT
        case 0x09: {
          const decoded = decodeSwapInputs(inputHex, false);
          const pathAddrs = decoded.pathAddrs ?? [];
          const tokenIn = pathAddrs[0];
          const tokenOut = pathAddrs[pathAddrs.length - 1];
          const rec = resolveSentinelRecipient(decoded.recipient, txOwner);
          const exactOutRaw = decoded.amtA.toString();
          const maxInRaw = decoded.amtB.toString();


          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap v2',
            functionName: 'V2_SWAP_EXACT_OUT',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: tokenIn,
            outputTokenAddress: tokenOut,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: maxInRaw,
            minOutputRaw: exactOutRaw,
            isPartialDecode: true,
            summary: `Swap up to ${maxInRaw} raw units of ${shortHexAddr(tokenIn)} -> exact ${exactOutRaw} raw units of ${shortHexAddr(tokenOut)} to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x0b WRAP_ETH
        case 0x0b: {
          if (inputHex.length !== 130 || !/^0x0{24}/.test(inputHex)) throw Error('wrap');
          const [rawRec, amount] = decodeAbiParameters(PARAMS_ADDR_UINT, inputHex);
          const rec = resolveSentinelRecipient(rawRec, txOwner);
          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Universal Router',
            functionName: 'WRAP_ETH',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: amount === CONTRACT_BALANCE_SENTINEL ? undefined : amount.toString(),
            amountSource: amount === CONTRACT_BALANCE_SENTINEL ? 'contract_balance' : undefined,
            inputIsNative: true,
            summary: `Wrap native ETH to WETH for ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x0c UNWRAP_WETH
        case 0x0c: {
          if (inputHex.length !== 130 || !/^0x0{24}/.test(inputHex)) throw Error('unwrap');
          const [rawRec, amountMin] = decodeAbiParameters(PARAMS_ADDR_UINT, inputHex);
          const rec = resolveSentinelRecipient(rawRec, txOwner);
          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Universal Router',
            functionName: 'UNWRAP_WETH',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            minOutputRaw: amountMin.toString(),
            minOutputIsNative: true,
            summary: `Unwrap WETH -> native ETH (declared min ${amountMin.toString()} wei) to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x04 SWEEP
        case 0x04: {
          const [token, rawRec, amountMin] = decodeAbiParameters(PARAMS_TOKEN_ADDR_UINT, inputHex);
          const rec = resolveSentinelRecipient(rawRec, txOwner);
          const isEth = token.toLowerCase() === ETH_SENTINEL;
          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Universal Router',
            functionName: 'SWEEP',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: isEth ? undefined : token,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            minOutputRaw: amountMin.toString(),
            minOutputIsNative: isEth,
            summary: `Sweep remaining ${isEth ? 'native ETH' : shortHexAddr(token)} (min ${amountMin.toString()}) to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x05 TRANSFER
        case 0x05: {
          const [token, rawRec, value] = decodeAbiParameters(PARAMS_TOKEN_ADDR_UINT, inputHex);
          const rec = resolveSentinelRecipient(rawRec, txOwner);
          const isEth = token.toLowerCase() === ETH_SENTINEL;
          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Universal Router',
            functionName: 'TRANSFER',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: isEth ? undefined : token,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: value.toString(),
            summary: `Transfer ${value.toString()} raw units of ${isEth ? 'native ETH' : shortHexAddr(token)} to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x02 PERMIT2_TRANSFER_FROM
        case 0x02: {
          const [token, rawRec, amount] = decodeAbiParameters(PARAMS_PERMIT2_TRANSFER, inputHex);
          const rec = resolveSentinelRecipient(rawRec, txOwner);
          subActions.push({
            // This opcode consumes an existing allowance. It is not a SignatureTransfer permit.
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Permit2',
            functionName: 'PERMIT2_TRANSFER_FROM',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: token,
            owner: txOwner,
            recipient: rec.mapped,
            recipientRole: rec.kind === 'msg_sender' ? 'sender' : rec.kind,
            amountRaw: amount.toString(),

            summary: `Pull ${amount.toString()} raw units of ${shortHexAddr(token)} via Permit2 to ${formatRecipientNote(rec.kind, rec.mapped)}`,
          });
          break;
        }

        // 0x0a PERMIT2_PERMIT
        case 0x0a: {
          const [permitSingle] = decodeAbiParameters(PARAMS_PERMIT2_SINGLE, inputHex);
          const amt = BigInt(permitSingle.details.amount);
          const unlimited = isUnlimitedUint160(amt);
          subActions.push({
            kind: 'PERMIT2_SINGLE',
            functionName: 'PERMIT2_PERMIT',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            tokenAddress: permitSingle.details.token,
            spender: permitSingle.spender,
            owner: txOwner,
            amountRaw: amt.toString(),
            deadline: BigInt(permitSingle.details.expiration).toString(),
            sigDeadline: permitSingle.sigDeadline.toString(),
            isUnlimited: unlimited,
            allowanceScope: 'time_bounded_permit2',
            summary: `Execute Permit2 permit on ${shortHexAddr(permitSingle.details.token)} for ${shortHexAddr(permitSingle.spender)}`,
          });
          break;
        }

        // 0x03 PERMIT2_PERMIT_BATCH
        case 0x03: {
          const [permitBatch] = decodeAbiParameters(PARAMS_PERMIT2_BATCH, inputHex);
          const batchUnlimited = permitBatch.details.some((d) => isUnlimitedUint160(BigInt(d.amount)));
          subActions.push({
            kind: 'PERMIT2_BATCH',
            functionName: 'PERMIT2_PERMIT_BATCH',
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            spender: permitBatch.spender,
            owner: txOwner,
            sigDeadline: permitBatch.sigDeadline.toString(),
            isUnlimited: batchUnlimited,
            allowanceScope: 'time_bounded_permit2',
            subActions: permitBatch.details.map((d) => ({
              kind: 'PERMIT2_SINGLE',
              functionName: 'PermitBatchItem',
              targetContract: routerAddress,
              tokenAddress: d.token,
              spender: permitBatch.spender,
              owner: txOwner,
              amountRaw: BigInt(d.amount).toString(),
              deadline: BigInt(d.expiration).toString(),
              isUnlimited: isUnlimitedUint160(BigInt(d.amount)),
              allowanceScope: 'time_bounded_permit2',
              summary: `Permit2 item: ${shortHexAddr(d.token)} for ${shortHexAddr(permitBatch.spender)}`,
            })),
            summary: `Execute Permit2 batch permit (${permitBatch.details.length} token(s)) for ${shortHexAddr(permitBatch.spender)}`,
          });
          break;
        }

        case 0x40: {
          if (params.chainId !== 42161 || routerAddress?.toLowerCase() !== '0x2d01411773c8c24805306e89a41f7855c3c4fe65') {
            hasUnsupportedCommand = true;
            unsupportedCommands.push(cmdHex);
            break;
          }
          const [deposit] = decodeAbiParameters(ACROSS_INPUT, inputHex);
          const dest = deposit.destinationChainId;
          const destinationKnown = dest > 0n && dest !== 42161n && dest <= BigInt(Number.MAX_SAFE_INTEGER);
          const outputToken = deposit.outputToken === ETH_SENTINEL ? undefined : deposit.outputToken;
          subActions.push({
            kind: 'PROTOCOL_CALL', protocolName: 'Across', functionName: 'ACROSS_V4_DEPOSIT_V3',
            commandOpcode: cmdHex, targetContract: routerAddress, owner: txOwner,
            recipient: deposit.recipient, tokenAddress: deposit.inputToken,
            inputIsNative: deposit.useNative,
            amountRaw: deposit.inputAmount === CONTRACT_BALANCE_SENTINEL ? undefined : deposit.inputAmount.toString(),
            outputTokenAddress: outputToken, deadline: String(deposit.fillDeadline),
            isPartialDecode: true,
            bridgeDetails: {
              bridgeProtocol: 'Across', sourceChainId: params.chainId, destinationKnown,
              destinationChainId: destinationKnown ? Number(dest) : undefined,
              destinationTokenAddress: outputToken, destinationAmountRaw: deposit.outputAmount.toString(),
            },
            summary: 'Across bridge deposit requested. Delivery and destination execution unverified.',
          });
          break;
        }

        // 0x10 V4_SWAP
        case 0x10: {
          if (!deployedWeth(params.chainId, routerAddress)) throw Error('version');
          const plan = decodeV4(inputHex, txOwner);
          plan.targetContract = routerAddress;
          subActions.push(plan);
          if (plan.unsupportedCommands?.length) {
            hasUnsupportedCommand = true;
            unsupportedCommands.push(`V4_SWAP (${cmdHex} × ${plan.commandCount}): ${plan.unsupportedCommands.join(', ')}`);
          }
          break;
        }

        // 0x06 PAY_PORTION / 0x07 PAY_PORTION_FULL_PRECISION / 0x0e BALANCE_CHECK / 0x21 EXECUTE_SUB_PLAN / 0x40 ACROSS etc.
        default: {
          hasUnsupportedCommand = true;
          unsupportedCommands.push(cmdHex);
          subActions.push({
            kind: 'PROTOCOL_CALL',
            protocolName: 'Uniswap Universal Router',
            functionName: `UnsupportedCommand(${cmdHex})`,
            commandOpcode: cmdHex,
            targetContract: routerAddress,
            owner: txOwner,
            isPartialDecode: true,
            summary: `Unsupported Universal Router command opcode ${cmdHex} (not statically decoded)`,
          });
          break;
        }
      }
    } catch {
      hasUnsupportedCommand = true;
      unsupportedCommands.push(`${cmdHex} (malformed input)`);
      subActions.push({
        kind: 'PROTOCOL_CALL',
        protocolName: 'Uniswap Universal Router',
        functionName: `UnparsedCommand(${cmdHex})`,
        commandOpcode: cmdHex,
        targetContract: routerAddress,
        owner: txOwner,
        isPartialDecode: true,
        summary: `Universal Router command ${cmdHex} input could not be decoded cleanly`,
      });
    }
    for (const item of subActions.slice(start)) {
      if (rawByte & 0x80) item.conditional = true;
    }
  }

  // Promote a leg to a final bound only for a single unambiguous delivery.
  const weth = deployedWeth(params.chainId, routerAddress);
  const prefix = subActions[0];
  const wrap = prefix?.functionName === 'WRAP_ETH';
  const steps = wrap || prefix?.functionName === 'PERMIT2_TRANSFER_FROM' ? subActions.slice(1) : subActions;
  const [first, last] = steps;
  const v4 = first?.functionName === 'V4_SWAP';
  const plan = first?.subActions ?? [];
  const settleFirst = plan[0]?.functionName?.startsWith('SETTLE');
  const leg = v4 ? plan[settleFirst ? 1 : 0] : first;
  const settle = plan[settleFirst ? 0 : 1];
  const take = plan[2];
  const simple = leg?.parameterStatus!=='unverified' && !hasUnsupportedCommand && !subActions.some(a => a.conditional) &&
    leg?.functionName?.includes('_SWAP_EXACT_') && (leg.tokenAddress || leg.inputIsNative) &&
    (leg.outputTokenAddress || leg.minOutputIsNative) && (!wrap || (prefix.recipientRole==='router' &&
      weth && leg.tokenAddress?.toLowerCase()===weth)) && (!v4 ||
      (plan.length === 3 && settle?.functionName?.startsWith('SETTLE') &&
       (!settleFirst || (settle.functionName==='SETTLE' && settle.amountRaw!==undefined &&
         settle.amountRaw===leg.amountRaw && !leg.functionName.includes('EXACT_OUT'))) &&
       settle.tokenAddress === leg.tokenAddress && ['TAKE','TAKE_ALL'].includes(take?.functionName ?? '') &&
       take.outputTokenAddress === leg.outputTokenAddress && (take.amountSource === 'open_delta' || take.functionName === 'TAKE_ALL')));
  if (simple && leg) {
    const delivery = v4 ? take : leg;
    primaryTokenIn = leg.tokenAddress;
    primaryAmountInRaw = leg.amountRaw;
    primaryInputIsNative = wrap || !!leg.inputIsNative;
    if (steps.length === 1 && delivery.recipient) {
      primaryRecipient = delivery.recipient;
      primaryTokenOut = leg.outputTokenAddress;
      primaryMinOutputRaw = leg.minOutputRaw;
      primaryMinOutputIsNative = !!leg.minOutputIsNative;
    } else if (steps.length === 2 && weth && leg.outputTokenAddress?.toLowerCase() === weth &&
        delivery.recipientRole === 'router' && last.functionName === 'UNWRAP_WETH' && last.recipient) {
      primaryRecipient = last.recipient;
      primaryMinOutputIsNative = true;
      primaryMinOutputRaw = last.minOutputRaw;
    }
  }

  return {
    subActions,
    commandCount,
    unsupportedCommands,
    hasUnsupportedCommand,
    isPartialDecode: true, // Always true for Universal Router execution (no pool/transfer simulation)
    primaryTokenIn,
    primaryAmountInRaw,
    primaryTokenOut,
    primaryMinOutputRaw,
    primaryMinOutputIsNative,
    primaryInputIsNative,
    primaryRecipient,
  };
}
