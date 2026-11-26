import { createRdkClient, type CreateRdkClientOptions } from "@qorechain/rdk";
import { loadConfig, type MedVaultConfig } from "./config.js";

/** Return validated runtime configuration from environment variables. */
export function getConfig(): MedVaultConfig {
  return loadConfig();
}

/** Build an RdkClient from validated environment configuration. */
export function getClient(cfg: MedVaultConfig = loadConfig()) {
  const endpoints: CreateRdkClientOptions["endpoints"] = {};
  if (cfg.restUrl) endpoints.rest = cfg.restUrl;
  if (cfg.rpcUrl) endpoints.rpc = cfg.rpcUrl;
  if (cfg.evmRpcUrl) endpoints.evmRpc = cfg.evmRpcUrl;
  return createRdkClient({ network: cfg.network, endpoints });
}

/** Configured rollup ID (from QORE_ROLLUP_ID). */
export const ROLLUP_ID = loadConfig().rollupId;

/** Configured gas price (from QORE_GAS_PRICE). */
export const GAS_PRICE = loadConfig().gasPrice;
