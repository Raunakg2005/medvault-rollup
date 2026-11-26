import "dotenv/config";
import { resolve } from "node:path";
import { isValidRollupId } from "@qorechain/rdk";

export type QoreNetwork = "testnet" | "mainnet";

export interface MedVaultConfig {
  network: QoreNetwork;
  chainId: string;
  rollupId: string;
  restUrl?: string;
  rpcUrl?: string;
  evmRpcUrl: string;
  gasPrice: string;
  grantDenom: string;
  expectedSequencerPubKeyHex?: string;
  artifactPath: string;
  statePath: string;
  receiptDir: string;
  server: {
    host: string;
    port: number;
    maxBodyBytes: number;
    rateLimitMax: number;
    rateLimitWindowMs: number;
    apiToken?: string;
    requestTimeoutMs: number;
    headersTimeoutMs: number;
    keepAliveTimeoutMs: number;
    indexPath: string;
  };
  demo: {
    trialId: string;
    recipient: string;
    depositUqor: bigint;
    withdrawalUqor: string;
    milestoneRef: string;
  };
}

function parseNetwork(raw: string | undefined): QoreNetwork {
  const normalized = (raw ?? "testnet").trim().toLowerCase();
  if (normalized === "testnet" || normalized === "mainnet") {
    return normalized;
  }
  throw new Error(`Invalid QORE_NETWORK "${raw}": expected "testnet" or "mainnet"`);
}

function parsePositiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${name} "${raw}": expected a positive integer`);
  }
  return parsed;
}

function parseNonNegativePort(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid ${name} "${raw}": expected a port between 0 and 65535`);
  }
  return parsed;
}

function parsePositiveBigIntStr(raw: string | undefined, fallback: string, name: string): string {
  const val = (raw ?? fallback).trim();
  let parsed: bigint;
  try {
    parsed = BigInt(val);
  } catch {
    throw new Error(`Invalid ${name} "${raw}": expected a positive integer string`);
  }
  if (parsed <= 0n) {
    throw new Error(`Invalid ${name} "${raw}": expected a positive integer string`);
  }
  return parsed.toString();
}

function optionalTrimmed(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim();
  return trimmed && trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Load all MedVault Rollup settings from environment variables with validation.
 * Centralizes configuration so cryptographic, CLI, and HTTP modules stay free
 * of hardcoded chain IDs, addresses, timeouts, limits, or file paths.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): MedVaultConfig {
  const network = parseNetwork(env.QORE_NETWORK);
  const defaultChainId = network === "mainnet" ? "qorechain-vladi" : "qorechain-diana";
  const defaultEvmRpcUrl =
    network === "mainnet" ? "https://evm.qore.host" : "https://evm-testnet.qore.host";
  const chainId = optionalTrimmed(env.QORE_CHAIN_ID) ?? defaultChainId;
  const rollupId = optionalTrimmed(env.QORE_ROLLUP_ID) ?? "medvault-rollup";

  if (!isValidRollupId(rollupId)) {
    throw new Error(`Invalid QORE_ROLLUP_ID "${rollupId}"`);
  }

  const artifactsDir = resolve(process.cwd(), "artifacts");
  const artifactPath =
    optionalTrimmed(env.MEDVAULT_ARTIFACT_PATH) ?? resolve(artifactsDir, "latest-batch.json");
  const statePath =
    optionalTrimmed(env.MEDVAULT_STATE_PATH) ?? resolve(artifactsDir, "ledger-state.json");
  const receiptDir = optionalTrimmed(env.MEDVAULT_RECEIPT_DIR) ?? artifactsDir;
  const indexPath =
    optionalTrimmed(env.MEDVAULT_PUBLIC_INDEX_PATH) ??
    resolve(process.cwd(), "public", "index.html");

  const grantDenom = optionalTrimmed(env.MEDVAULT_GRANT_DENOM) ?? "uqor";
  const depositStr = parsePositiveBigIntStr(
    env.MEDVAULT_DEMO_DEPOSIT_UQOR,
    "1500000000",
    "MEDVAULT_DEMO_DEPOSIT_UQOR",
  );
  const withdrawalStr = parsePositiveBigIntStr(
    env.MEDVAULT_DEMO_WITHDRAWAL_UQOR,
    "500000000",
    "MEDVAULT_DEMO_WITHDRAWAL_UQOR",
  );

  return {
    network,
    chainId,
    rollupId,
    restUrl: optionalTrimmed(env.QORE_REST_URL),
    rpcUrl: optionalTrimmed(env.QORE_RPC_URL),
    evmRpcUrl: optionalTrimmed(env.QORE_EVM_RPC_URL) ?? defaultEvmRpcUrl,
    gasPrice: optionalTrimmed(env.QORE_GAS_PRICE) ?? "0.15uqor",
    grantDenom,
    expectedSequencerPubKeyHex: optionalTrimmed(env.MEDVAULT_EXPECTED_SEQUENCER_PUBKEY_HEX),
    artifactPath,
    statePath,
    receiptDir,
    server: {
      host: optionalTrimmed(env.MEDVAULT_HOST) ?? "127.0.0.1",
      port: parseNonNegativePort(env.MEDVAULT_PORT ?? env.PORT, 3000, "MEDVAULT_PORT/PORT"),
      maxBodyBytes: parsePositiveInt(
        env.MEDVAULT_MAX_BODY_BYTES,
        1_048_576,
        "MEDVAULT_MAX_BODY_BYTES",
      ),
      rateLimitMax: parsePositiveInt(
        env.MEDVAULT_RATE_LIMIT_MAX,
        60,
        "MEDVAULT_RATE_LIMIT_MAX",
      ),
      rateLimitWindowMs: parsePositiveInt(
        env.MEDVAULT_RATE_LIMIT_WINDOW_MS,
        60_000,
        "MEDVAULT_RATE_LIMIT_WINDOW_MS",
      ),
      apiToken: optionalTrimmed(env.MEDVAULT_API_TOKEN),
      requestTimeoutMs: parsePositiveInt(
        env.MEDVAULT_REQUEST_TIMEOUT_MS,
        15_000,
        "MEDVAULT_REQUEST_TIMEOUT_MS",
      ),
      headersTimeoutMs: parsePositiveInt(
        env.MEDVAULT_HEADERS_TIMEOUT_MS,
        10_000,
        "MEDVAULT_HEADERS_TIMEOUT_MS",
      ),
      keepAliveTimeoutMs: parsePositiveInt(
        env.MEDVAULT_KEEP_ALIVE_TIMEOUT_MS,
        5_000,
        "MEDVAULT_KEEP_ALIVE_TIMEOUT_MS",
      ),
      indexPath,
    },
    demo: {
      trialId: optionalTrimmed(env.MEDVAULT_DEMO_TRIAL_ID) ?? "ONCO-2026-IND",
      recipient:
        optionalTrimmed(env.MEDVAULT_DEMO_RECIPIENT) ??
        "qor1hospitalmumbai000000000000000000000demo",
      depositUqor: BigInt(depositStr),
      withdrawalUqor: withdrawalStr,
      milestoneRef:
        optionalTrimmed(env.MEDVAULT_DEMO_MILESTONE_REF) ?? "ONCO-2026-IND:PHASE-III-INTERIM",
    },
  };
}
