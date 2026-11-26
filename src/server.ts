import "dotenv/config";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { getClient, ROLLUP_ID } from "./client.js";
import { verifyBatchArtifact } from "./medvault/ledger.js";
import { runMedVaultDemo } from "./medvault/demo-flow.js";
import type { MedVaultBatchArtifact } from "./medvault/types.js";

const PORT = Number(process.env.PORT ?? 3000);
const INDEX_PATH = resolve(process.cwd(), "public", "index.html");

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${PORT}`);

  if (req.method === "GET" && url.pathname === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(readFileSync(INDEX_PATH, "utf-8"));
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
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          chainId: "qorechain-diana",
          rollupId: ROLLUP_ID,
          latestHeight: height,
          params,
          rollup,
        }),
      );
    } catch (err) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: String(err) }));
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/demo") {
    try {
      const result = await runMedVaultDemo();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, ...result }));
    } catch (err) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: String(err) }));
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/verify") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      try {
        const artifact = JSON.parse(body) as MedVaultBatchArtifact;
        const report = verifyBatchArtifact(artifact);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(report));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ valid: false, errors: [String(err)] }));
      }
    });
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

server.listen(PORT, () => {
  console.log(`MedVault Rollup Console running at http://localhost:${PORT}`);
});
