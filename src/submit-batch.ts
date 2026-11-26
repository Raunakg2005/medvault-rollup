import "dotenv/config";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { getClient, ROLLUP_ID } from "./client.js";
import { runMedVaultDemo } from "./medvault/demo-flow.js";
import { verifyBatchArtifact } from "./medvault/ledger.js";
import type { MedVaultBatchArtifact } from "./medvault/types.js";
import { connectOperator } from "./signer.js";

async function loadOrBuildBatch(): Promise<MedVaultBatchArtifact> {
  const artifactPath = resolve(process.cwd(), "artifacts", "latest-batch.json");
  if (existsSync(artifactPath)) {
    const raw = readFileSync(artifactPath, "utf-8");
    const artifact = JSON.parse(raw) as MedVaultBatchArtifact;
    const report = verifyBatchArtifact(artifact);
    if (!report.valid) {
      throw new Error(`Refusing to submit unverified batch: ${report.errors.join("; ")}`);
    }
    return artifact;
  }
  const demo = await runMedVaultDemo();
  if (!demo.verification.valid) {
    throw new Error(`Demo batch failed verification: ${demo.verification.errors.join("; ")}`);
  }
  return demo.artifact;
}

async function main(): Promise<void> {
  const artifact = await loadOrBuildBatch();
  const client = getClient();
  const tx = await connectOperator(client);

  const res = await tx.submitBatch(
    {
      rollupId: ROLLUP_ID,
      batchIndex: artifact.batchIndex,
      stateRoot: artifact.stateRoot,
      prevStateRoot: artifact.prevStateRoot,
      withdrawalsRoot: artifact.withdrawalsRoot,
      txCount: artifact.txCount,
    },
    { anchor: "require" },
  );
  console.log(`MedVault batch #${artifact.batchIndex} submitted: ${res.transactionHash} (code ${res.code})`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
