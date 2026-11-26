import {
  PRECOMPILE_ADDRESSES,
  createEvmClient,
  decodeEvmError,
  gasPrice,
  toHexChainId,
} from "@qorechain/evm";
import type { Transport } from "viem";
import { loadConfig, type MedVaultConfig } from "../config.js";

export interface EvmEngineTelemetry {
  connected: boolean;
  evmRpcUrl: string;
  evmChainId?: number;
  evmChainIdHex?: string;
  latestEvmBlock?: string;
  gasPriceWei?: string;
  precompiles: typeof PRECOMPILE_ADDRESSES;
  error?: string;
}

/**
 * Query live QoreChain EVM Engine telemetry using `@qorechain/evm`:
 * auto-detects numeric EVM chain ID (`eth_chainId`), fetches the latest EVM
 * block and gas price, and exposes QoreChain precompile addresses (`pqcVerify`,
 * `pqcKeyStatus`, `crossVmBridge`) matching the Enterprise EVM rollup profile.
 */
export async function getEvmEngineTelemetry(opts?: {
  cfg?: MedVaultConfig;
  transport?: Transport;
}): Promise<EvmEngineTelemetry> {
  const cfg = opts?.cfg ?? loadConfig();
  try {
    const evm = await createEvmClient({
      rpcUrl: cfg.evmRpcUrl,
      transport: opts?.transport,
    });
    const [evmChainId, latestBlock, currentGasPrice] = await Promise.all([
      evm.getChainId(),
      evm.publicClient.getBlockNumber(),
      gasPrice(evm.publicClient),
    ]);
    return {
      connected: true,
      evmRpcUrl: cfg.evmRpcUrl,
      evmChainId,
      evmChainIdHex: toHexChainId(evmChainId),
      latestEvmBlock: latestBlock.toString(),
      gasPriceWei: currentGasPrice.toString(),
      precompiles: PRECOMPILE_ADDRESSES,
    };
  } catch (err) {
    const decoded = decodeEvmError(err);
    return {
      connected: false,
      evmRpcUrl: cfg.evmRpcUrl,
      precompiles: PRECOMPILE_ADDRESSES,
      error: decoded.message,
    };
  }
}
