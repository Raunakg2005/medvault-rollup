import { checkPreflight, signerFromEnv } from "@qorechain/rdk";
import { getClient } from "./client.js";
import { loadConfig } from "./config.js";
import { buildConfig } from "../rollup.config.js";

async function main(): Promise<void> {
  const cfg = loadConfig();
  const client = getClient(cfg);
  const signer = await signerFromEnv();
  const signerAddress = signer ? (await signer.getAccounts())[0]?.address : undefined;
  const result = await checkPreflight(client, {
    config: buildConfig().get(),
    signerAddress,
    expectedNetwork: cfg.network,
  });
  for (const c of result.checks)
    console.log(
      `${c.status === "ok" ? "OK " : c.status === "warn" ? "!! " : "XX "} ${c.label}${c.detail ? " — " + c.detail : ""}${c.hint ? " (" + c.hint + ")" : ""}`,
    );
  console.log(result.ok ? "All checks passed." : "Some checks failed.");
  process.exit(result.ok ? 0 : 1);
}

main().catch((e) => {
  console.error(e instanceof Error ? e.message : e);
  process.exit(1);
});
