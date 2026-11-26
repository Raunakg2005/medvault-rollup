import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { getClient } from "./client.js";
import { loadConfig, type MedVaultConfig } from "./config.js";
import { runMedVaultDemo } from "./medvault/demo-flow.js";
import { getEvmEngineTelemetry } from "./medvault/evm-bridge.js";
import { verifyBatchArtifact } from "./medvault/ledger.js";
import type { MedVaultBatchArtifact } from "./medvault/types.js";

class PayloadTooLargeError extends Error {}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
  );
}

function sendJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  applySecurityHeaders(res);
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.writeHead(statusCode, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function readLimitedBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolveBody, rejectBody) => {
    let size = 0;
    const chunks: Buffer[] = [];
    let aborted = false;

    req.on("data", (chunk: Buffer) => {
      if (aborted) return;
      size += chunk.length;
      if (size > maxBytes) {
        aborted = true;
        req.resume();
        rejectBody(new PayloadTooLargeError(`Request body exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (!aborted) {
        resolveBody(Buffer.concat(chunks).toString("utf-8"));
      }
    });

    req.on("error", (err) => {
      if (!aborted) rejectBody(err);
    });
  });
}

function isAuthorized(req: IncomingMessage, apiToken: string | undefined): boolean {
  if (!apiToken) return true;
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) return false;
  const provided = Buffer.from(header.slice("Bearer ".length), "utf-8");
  const expected = Buffer.from(apiToken, "utf-8");
  if (provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/** Validate untrusted HTTP JSON body structure before passing into cryptographic verification. */
export function validateArtifactPayload(raw: unknown): string[] {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return ["Payload must be a JSON object"];
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  for (const field of [
    "chainId",
    "rollupId",
    "prevStateRoot",
    "stateRoot",
    "withdrawalsRoot",
    "epoch",
    "ciphertextCommitment",
    "sealedBlobBase64",
    "anchorSignBytesHex",
    "anchorSignatureHex",
    "pqcPublicKeyHex",
  ]) {
    if (!isNonEmptyString(obj[field])) {
      errors.push(`Field "${field}" must be a non-empty string`);
    }
  }

  if (typeof obj.batchIndex !== "number" || !Number.isInteger(obj.batchIndex) || obj.batchIndex < 0) {
    errors.push('Field "batchIndex" must be a non-negative integer');
  }
  if (typeof obj.txCount !== "number" || !Number.isInteger(obj.txCount) || obj.txCount <= 0) {
    errors.push('Field "txCount" must be a positive integer');
  }
  if (!Array.isArray(obj.withdrawals)) {
    errors.push('Field "withdrawals" must be an array');
  }
  if (!Array.isArray(obj.withdrawalProofs)) {
    errors.push('Field "withdrawalProofs" must be an array');
  }
  return errors;
}

export function createMedVaultServer(
  serverOverrides?: Partial<MedVaultConfig["server"]>,
): Server {
  const baseCfg = loadConfig();
  const serverCfg: MedVaultConfig["server"] = {
    ...baseCfg.server,
    ...serverOverrides,
  };
  const cachedIndexHtml = readFileSync(serverCfg.indexPath, "utf-8");

  const startMs = Date.now();
  const hitsByIp = new Map<string, number[]>();
  const metrics = {
    requestsTotal: 0,
    verifyPassedTotal: 0,
    verifyFailedTotal: 0,
    rateLimitedTotal: 0,
  };

  function checkRateLimit(req: IncomingMessage): boolean {
    const ip = req.socket.remoteAddress ?? "unknown";
    const now = Date.now();
    const cutoff = now - serverCfg.rateLimitWindowMs;
    const prev = hitsByIp.get(ip) ?? [];
    const recent = prev.filter((ts) => ts > cutoff);
    if (recent.length >= serverCfg.rateLimitMax) {
      hitsByIp.set(ip, recent);
      return false;
    }
    recent.push(now);
    hitsByIp.set(ip, recent);
    return true;
  }

  const server = createServer(async (req, res) => {
    metrics.requestsTotal += 1;
    const url = new URL(req.url ?? "/", `http://${serverCfg.host}:${serverCfg.port}`);

    if (req.method === "GET" && url.pathname === "/") {
      applySecurityHeaders(res);
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(cachedIndexHtml);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/health") {
      sendJson(res, 200, {
        ok: true,
        service: "medvault-rollup",
        chainId: baseCfg.chainId,
        rollupId: baseCfg.rollupId,
      });
      return;
    }

    if (req.method === "GET" && url.pathname === "/metrics") {
      applySecurityHeaders(res);
      const uptimeSecs = Math.floor((Date.now() - startMs) / 1000);
      const body = [
        "# TYPE medvault_requests_total counter",
        `medvault_requests_total ${metrics.requestsTotal}`,
        "# TYPE medvault_verify_passed_total counter",
        `medvault_verify_passed_total ${metrics.verifyPassedTotal}`,
        "# TYPE medvault_verify_failed_total counter",
        `medvault_verify_failed_total ${metrics.verifyFailedTotal}`,
        "# TYPE medvault_rate_limited_total counter",
        `medvault_rate_limited_total ${metrics.rateLimitedTotal}`,
        "# TYPE medvault_process_uptime_seconds gauge",
        `medvault_process_uptime_seconds ${uptimeSecs}`,
        "",
      ].join("\n");
      res.writeHead(200, { "Content-Type": "text/plain; version=0.0.4; charset=utf-8" });
      res.end(body);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/testnet") {
      try {
        const client = getClient(baseCfg);
        const [height, params, evm] = await Promise.all([
          client.rest.getLatestHeight(),
          client.params(),
          getEvmEngineTelemetry({ cfg: baseCfg }),
        ]);
        let rollup: unknown = null;
        try {
          rollup = await client.rest.getRollup(baseCfg.rollupId);
        } catch {
          rollup = null;
        }
        sendJson(res, 200, {
          ok: true,
          chainId: baseCfg.chainId,
          rollupId: baseCfg.rollupId,
          latestHeight: height,
          params,
          rollup,
          evm,
        });
      } catch (err) {
        sendJson(res, 502, { ok: false, error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    if (req.method === "POST" && (url.pathname === "/api/demo" || url.pathname === "/api/verify")) {
      if (!checkRateLimit(req)) {
        metrics.rateLimitedTotal += 1;
        const retrySecs = String(Math.ceil(serverCfg.rateLimitWindowMs / 1000));
        sendJson(
          res,
          429,
          { ok: false, error: "Rate limit exceeded" },
          { "Retry-After": retrySecs },
        );
        return;
      }

      if (!isAuthorized(req, serverCfg.apiToken)) {
        sendJson(res, 401, { ok: false, error: "Unauthorized" });
        return;
      }

      if (url.pathname === "/api/demo") {
        try {
          const result = await runMedVaultDemo();
          sendJson(res, 200, { ok: true, ...result });
        } catch (err) {
          sendJson(res, 500, { ok: false, error: err instanceof Error ? err.message : String(err) });
        }
        return;
      }

      try {
        const body = await readLimitedBody(req, serverCfg.maxBodyBytes);
        const parsed = JSON.parse(body) as unknown;
        const schemaErrors = validateArtifactPayload(parsed);
        if (schemaErrors.length > 0) {
          metrics.verifyFailedTotal += 1;
          sendJson(res, 400, { valid: false, errors: schemaErrors });
          return;
        }
        const report = verifyBatchArtifact(parsed as MedVaultBatchArtifact, {
          expectedSequencerPubKeyHex: baseCfg.expectedSequencerPubKeyHex,
        });
        if (report.valid) {
          metrics.verifyPassedTotal += 1;
        } else {
          metrics.verifyFailedTotal += 1;
        }
        sendJson(res, 200, report);
      } catch (err) {
        metrics.verifyFailedTotal += 1;
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { valid: false, errors: [err.message] }, { Connection: "close" });
          return;
        }
        sendJson(res, 400, {
          valid: false,
          errors: [err instanceof Error ? err.message : String(err)],
        });
      }
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  server.requestTimeout = serverCfg.requestTimeoutMs;
  server.headersTimeout = serverCfg.headersTimeoutMs;
  server.keepAliveTimeout = serverCfg.keepAliveTimeoutMs;
  return server;
}

const isEntrypoint = process.argv[1]?.replace(/\\/g, "/").endsWith("server.ts");
if (isEntrypoint) {
  const cfg = loadConfig();
  const server = createMedVaultServer(cfg.server);
  server.listen(cfg.server.port, cfg.server.host, () => {
    console.log(
      `MedVault Rollup Console running at http://${cfg.server.host}:${cfg.server.port}`,
    );
  });
  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
