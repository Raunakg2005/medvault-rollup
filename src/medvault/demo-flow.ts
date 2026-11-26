import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { bytesToHex } from "@qorechain/rdk";
import { getClient } from "../client.js";
import { loadConfig } from "../config.js";
import { getEvmEngineTelemetry } from "./evm-bridge.js";
import { MedVaultLedger, verifyBatchArtifact } from "./ledger.js";
import { MedVaultConfidentialStore } from "./vault.js";
import type { ClinicalCheckpoint } from "./types.js";

export async function runMedVaultDemo() {
  const cfg = loadConfig();
  const vault = new MedVaultConfidentialStore(cfg.chainId, cfg.rollupId);

  // 1. Generate ML-KEM-1024 + X25519 keys for authorized healthcare stakeholders
  const hospitalKeys = MedVaultConfidentialStore.createMemberKeys();
  const regulatorKeys = MedVaultConfidentialStore.createMemberKeys();
  const revokedSiteKeys = MedVaultConfidentialStore.createMemberKeys();

  vault.registerMember("hospital-mumbai", hospitalKeys);
  vault.registerMember("regulator-cdsco", regulatorKeys);
  vault.registerMember("trial-site-temp", revokedSiteKeys);

  // Rotate epoch by revoking temporary site before sealing confidential clinical batch
  const rotation = vault.revokeMember("trial-site-temp");
  const epochKey = vault.epochManager.currentKey;

  const checkpoints: ClinicalCheckpoint[] = [
    {
      id: "cp-001",
      trialId: cfg.demo.trialId,
      siteId: "hospital-mumbai",
      phase: "Phase III",
      patientCohortHash: "0x8a9f4b21c3e0d712a9881b20c455f1990e3c7a12d9e4f1108877665544332211",
      biomarkerSummary: "Cohort-A median progression-free survival delta +4.2 mo; QC verified",
      adverseEventsCount: 1,
      recordedAt: new Date().toISOString(),
    },
    {
      id: "cp-002",
      trialId: cfg.demo.trialId,
      siteId: "hospital-mumbai",
      phase: "Phase III",
      patientCohortHash: "0x3c11d0e8a4b29901f4421a8e7c556011d9902b3c4d5e6f7a8b9c0d1e2f3a4b5c",
      biomarkerSummary: "Interim safety audit passed; blinded arm variance < 0.8%",
      adverseEventsCount: 0,
      recordedAt: new Date().toISOString(),
    },
    {
      id: "cp-003",
      trialId: "CARDIO-2026-SG",
      siteId: "hospital-mumbai",
      phase: "Phase II",
      patientCohortHash: "0x7712e9b0a1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbcc",
      biomarkerSummary: "Biomarker panel #14 sealed for regulatory review",
      adverseEventsCount: 0,
      recordedAt: new Date().toISOString(),
    },
  ];

  // Seal individual checkpoint envelope (hybrid ML-KEM-1024 + X25519) for Hospital + Regulator
  const sealedEnvelope = vault.sealCheckpoint(checkpoints[0], [
    MedVaultConfidentialStore.toRecipient(hospitalKeys),
    MedVaultConfidentialStore.toRecipient(regulatorKeys),
  ]);
  const openedByRegulator = vault.openCheckpoint(
    sealedEnvelope.text,
    regulatorKeys,
    checkpoints[0].trialId,
  );

  // 2. Build L2 rollup batch with sponsor grant deposit + milestone L1 withdrawal + ML-DSA-87 anchor
  const ledger = new MedVaultLedger({ chainId: cfg.chainId, rollupId: cfg.rollupId });
  ledger.depositGrant(cfg.demo.recipient, cfg.demo.depositUqor);

  for (const cp of checkpoints) {
    ledger.queueCheckpoint(cp);
  }
  ledger.queueGrantWithdrawal({
    recipient: cfg.demo.recipient,
    denom: cfg.grantDenom,
    amount: cfg.demo.withdrawalUqor,
    milestoneRef: cfg.demo.milestoneRef,
  });

  const artifact = ledger.buildAndSignBatch(vault);
  const pinnedKey = cfg.expectedSequencerPubKeyHex ?? bytesToHex(ledger.sequencerKeys.publicKey);
  const verification = verifyBatchArtifact(artifact, {
    expectedSequencerPubKeyHex: pinnedKey,
  });

  // 3. Query live QoreChain testnet + EVM Engine telemetry (non-fatal if offline)
  const evmTelemetry = await getEvmEngineTelemetry({ cfg });
  let testnetInfo: Record<string, unknown> = { connected: false, evm: evmTelemetry };
  try {
    const client = getClient(cfg);
    const [height, params] = await Promise.all([
      client.rest.getLatestHeight(),
      client.params(),
    ]);
    testnetInfo = {
      connected: true,
      chainId: cfg.chainId,
      latestHeight: height,
      minStakeForRollup: params.minStakeForRollup,
      defaultChallengeWindowSecs: params.defaultChallengeWindow,
      evm: evmTelemetry,
    };
  } catch (err) {
    testnetInfo = {
      connected: false,
      error: err instanceof Error ? err.message : String(err),
      evm: evmTelemetry,
    };
  }

  return {
    rotationEpoch: rotation.epoch.toString(),
    activeMembers: vault.members,
    epochKeyVerified: Boolean(epochKey.key.length === 32),
    sampleEnvelopePrefix: sealedEnvelope.text.slice(0, 42) + "...",
    regulatorOpenedTrialId: openedByRegulator.trialId,
    ledgerSnapshot: ledger.exportSnapshot(),
    artifact,
    verification,
    testnetInfo,
  };
}

async function main(): Promise<void> {
  const cfg = loadConfig();
  const result = await runMedVaultDemo();
  mkdirSync(dirname(cfg.artifactPath), { recursive: true });
  writeFileSync(cfg.artifactPath, JSON.stringify(result.artifact, null, 2), "utf-8");

  console.log("=== MedVault Rollup End-to-End Demo ===");
  console.log(`Rollup ID:            ${result.artifact.rollupId} (${result.artifact.chainId})`);
  console.log(`Epoch after revoke:   ${result.rotationEpoch} (members: ${result.activeMembers.join(", ")})`);
  console.log(`Sample QoreSeal env:  ${result.sampleEnvelopePrefix}`);
  console.log(`Regulator decrypted:  ${result.regulatorOpenedTrialId}`);
  console.log(`Batch Index:          ${result.artifact.batchIndex}`);
  console.log(`State Root:           ${result.artifact.stateRoot}`);
  console.log(`Withdrawals Root:     ${result.artifact.withdrawalsRoot}`);
  console.log(`Ciphertext Commit:    ${result.artifact.ciphertextCommitment}`);
  console.log(`ML-DSA-87 Verified:   ${result.verification.valid}`);
  console.log(`EVM Engine:           ${JSON.stringify(result.testnetInfo.evm)}`);
  console.log(`Testnet Status:       ${JSON.stringify(result.testnetInfo)}`);
  console.log(`Saved batch artifact: ${cfg.artifactPath}`);

  if (!result.verification.valid) {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1]?.replace(/\\/g, "/").endsWith("demo-flow.ts");
if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
