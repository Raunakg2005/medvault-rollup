import "dotenv/config";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { getClient, ROLLUP_ID } from "./client.js";
import { runMedVaultDemo } from "./medvault/demo-flow.js";
import { verifyBatchArtifact } from "./medvault/ledger.js";
import type { MedVaultBatchArtifact } from "./medvault/types.js";

const PORT = Number(process.env.PORT ?? 3000);
const MAX_BODY_BYTES = 1_048_576; // 1 MiB limit for JSON request bodies
const INDEX_PATH = resolve(process.cwd(), "public", "index.html");

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
  );
}

function sendJson(res: ServerResponse, statusCode: number, payload: unknown): void {
  applySecurityHeaders(res);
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
        rejectBody(new PayloadTooLargeError(`Request body exceeds ${maxBytes} bytes`));
        req.destroy();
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

class PayloadTooLargeError extends Error {}

export function createMedVaultServer(): Server {
  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);

    if (req.method === "GET" && url.pathname === "/") {
      applySecurityHeaders(res);
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(readFileSync(INDEX_PATH, "utf-8"));
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/health") {
      sendJson(res, 200, { ok: true, service: "medvault-rollup", rollupId: ROLLUP_ID });
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/testnet") {
      try {
        const client = getClient();
        const [height, params] = await Promise.all([
          client.rest.getLatestHeight(),
          client.params(),
        ]);
        let rollup: unknown = null;
        try {
          rollup = await client.rest.getRollup(ROLLUP_ID);
        } catch {
          rollup = null;
        }
        sendJson(res, 200, {
          ok: true,
          chainId: "qorechain-diana",
          rollupId: ROLLUP_ID,
          latestHeight: height,
          params,
          rollup,
        });
      } catch (err) {
        sendJson(res, 502, { ok: false, error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/demo") {
      try {
        const result = await runMedVaultDemo();
        sendJson(res, 200, { ok: true, ...result });
      } catch (err) {
        sendJson(res, 500, { ok: false, error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/verify") {
      try {
        const body = await readLimitedBody(req, MAX_BODY_BYTES);
        const artifact = JSON.parse(body) as MedVaultBatchArtifact;
        const report = verifyBatchArtifact(artifact);
        sendJson(res, 200, report);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { valid: false, errors: [err.message] });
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
}

const isEntrypoint = process.argv[1]?.replace(/\\/g, "/").endsWith("server.ts");
if (isEntrypoint) {
  const server = createMedVaultServer();
  server.listen(PORT, () => {
    console.log(`MedVault Rollup Console running at http://localhost:${PORT}`);
  });
  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
