import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { getClient } from "./client.js";
import { loadConfig, type MedVaultConfig } from "./config.js";
import { runMedVaultDemo } from "./medvault/demo-flow.js";
import { verifyBatchArtifact } from "./medvault/ledger.js";
import type { MedVaultBatchArtifact } from "./medvault/types.js";
import { connectOperator } from "./signer.js";

async function loadOrBuildBatch(cfg: MedVaultConfig): Promise<MedVaultBatchArtifact> {
  if (existsSync(cfg.artifactPath)) {
    const raw = readFileSync(cfg.artifactPath, "utf-8");
    const artifact = JSON.parse(raw) as MedVaultBatchArtifact;
    const report = verifyBatchArtifact(artifact, {
      expectedSequencerPubKeyHex: cfg.expectedSequencerPubKeyHex,
    });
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

function saveSubmissionReceipt(cfg: MedVaultConfig, receipt: Record<string, unknown>): string {
  mkdirSync(cfg.receiptDir, { recursive: true });
  const target = resolve(cfg.receiptDir, `receipt-batch-${String(receipt.batchIndex)}.json`);
  const tmp = `${target}.tmp`;
  writeFileSync(tmp, JSON.stringify(receipt, null, 2), "utf-8");
  renameSync(tmp, target);
  return target;
}

async function main(): Promise<void> {
  const cfg = loadConfig();
  const artifact = await loadOrBuildBatch(cfg);
  const client = getClient(cfg);

  // Reconcile against L1 before submitting so duplicate or out-of-order batches cannot be sent
  try {
    const latest = await client.rest.getLatestBatch(cfg.rollupId);
    const l1Index = Number(latest.batchIndex);
    if (Number.isFinite(l1Index)) {
      if (l1Index >= artifact.batchIndex) {
        console.log(
          `Batch #${artifact.batchIndex} already anchored on L1 (latest=${l1Index}); skipping idempotently.`,
        );
        return;
      }
      if (artifact.batchIndex !== l1Index + 1) {
        throw new Error(
          `Batch index gap: L1 latest is #${l1Index}, local artifact is #${artifact.batchIndex}`,
        );
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.startsWith("Batch index gap")) throw err;
    // First batch when no L1 batches exist yet proceeds cleanly
  }

  const tx = await connectOperator(client);
  const res = await tx.submitBatch(
    {
      rollupId: cfg.rollupId,
      batchIndex: artifact.batchIndex,
      stateRoot: artifact.stateRoot,
      prevStateRoot: artifact.prevStateRoot,
      withdrawalsRoot: artifact.withdrawalsRoot,
      txCount: artifact.txCount,
    },
    { anchor: "require" },
  );

  const receiptPath = saveSubmissionReceipt(cfg, {
    chainId: cfg.chainId,
    rollupId: cfg.rollupId,
    batchIndex: artifact.batchIndex,
    stateRoot: artifact.stateRoot,
    withdrawalsRoot: artifact.withdrawalsRoot,
    transactionHash: res.transactionHash,
    code: res.code,
    submittedAt: new Date().toISOString(),
  });
  console.log(
    `MedVault batch #${artifact.batchIndex} submitted: ${res.transactionHash} (code ${res.code}); receipt=${receiptPath}`,
  );
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
