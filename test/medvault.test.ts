import { describe, expect, it } from "vitest";
import { MedVaultLedger, verifyBatchArtifact } from "../src/medvault/ledger.js";
import { MedVaultConfidentialStore } from "../src/medvault/vault.js";
import type { ClinicalCheckpoint } from "../src/medvault/types.js";

function sampleCheckpoint(id = "cp-test-1"): ClinicalCheckpoint {
  return {
    id,
    trialId: "ONCO-2026-IND",
    siteId: "hospital-mumbai",
    phase: "Phase III",
    patientCohortHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    biomarkerSummary: "Cohort A positive response delta",
    adverseEventsCount: 0,
    recordedAt: "2026-11-26T16:00:00.000Z",
  };
}

describe("MedVault Rollup post-quantum confidentiality and settlement", () => {
  it("seals clinical checkpoints with ML-KEM-1024 for authorized recipients and rejects outsiders", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    const hospital = MedVaultConfidentialStore.createMemberKeys();
    const regulator = MedVaultConfidentialStore.createMemberKeys();
    const outsider = MedVaultConfidentialStore.createMemberKeys();

    const cp = sampleCheckpoint();
    const sealed = vault.sealCheckpoint(cp, [
      MedVaultConfidentialStore.toRecipient(hospital),
      MedVaultConfidentialStore.toRecipient(regulator),
    ]);

    expect(sealed.text.startsWith("qoreseal:")).toBe(true);
    const decrypted = vault.openCheckpoint(sealed.text, regulator, cp.trialId);
    expect(decrypted.id).toBe(cp.id);
    expect(decrypted.biomarkerSummary).toBe(cp.biomarkerSummary);

    expect(() => vault.openCheckpoint(sealed.text, outsider, cp.trialId)).toThrow();
  });

  it("rotates epoch keys on member revocation so removed sites cannot decrypt future batches", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    const hospital = MedVaultConfidentialStore.createMemberKeys();
    const revokedSite = MedVaultConfidentialStore.createMemberKeys();

    vault.registerMember("hospital", hospital);
    const joinRotation = vault.registerMember("temp-site", revokedSite);
    expect(joinRotation.envelope).not.toBeNull();

    // Temp site can read epoch 2 while active
    const batch1 = vault.sealBatchBlob(0, [sampleCheckpoint("cp-epoch-2")]);
    const epoch2Key = vault.epochManager.currentKey;
    const openedByTemp = vault.openBatchBlob(batch1.blob, epoch2Key);
    expect(openedByTemp).toHaveLength(1);

    // Revoke temp site -> rotates to epoch 4 (initial 1 -> +hospital 2 -> +temp-site 3 -> -temp-site 4)
    const revokeRotation = vault.revokeMember("temp-site");
    expect(revokeRotation.epoch).toBe(4n);
    expect(vault.members).toEqual(["hospital"]);

    // New batch under epoch 3 cannot be decrypted with epoch 2 key
    const batch2 = vault.sealBatchBlob(1, [sampleCheckpoint("cp-epoch-3")]);
    expect(() => vault.openBatchBlob(batch2.blob, epoch2Key)).toThrow();
    const openedByHospital = vault.openBatchBlob(batch2.blob);
    expect(openedByHospital[0]?.id).toBe("cp-epoch-3");
  });

  it("builds ML-DSA-87 signed settlement batches and verifiable SHAKE-256 withdrawal proofs", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    vault.registerMember("hospital", MedVaultConfidentialStore.createMemberKeys());

    const ledger = new MedVaultLedger({ chainId: "qorechain-diana", rollupId: "medvault-rollup" });
    const recipient = "qor1hospitalmumbai000000000000000000000demo";
    ledger.depositGrant(recipient, 2_000_000_000n);
    ledger.queueCheckpoint(sampleCheckpoint("cp-1"));
    ledger.queueCheckpoint(sampleCheckpoint("cp-2"));
    ledger.queueGrantWithdrawal({
      recipient,
      denom: "uqor",
      amount: "750000000",
      milestoneRef: "M1-PHASE3",
    });

    const artifact = ledger.buildAndSignBatch(vault);
    const report = verifyBatchArtifact(artifact);

    expect(report.valid).toBe(true);
    expect(report.checks.signatureValid).toBe(true);
    expect(report.checks.anchorSignBytesMatch).toBe(true);
    expect(report.checks.withdrawalsRootMatch).toBe(true);
    expect(report.checks.allWithdrawalProofsValid).toBe(true);
    expect(ledger.balanceOf(recipient)).toBe(1_250_000_000n);
  });

  it("detects stateRoot, withdrawalsRoot, and ML-DSA-87 signature tampering", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    vault.registerMember("hospital", MedVaultConfidentialStore.createMemberKeys());

    const ledger = new MedVaultLedger({ chainId: "qorechain-diana", rollupId: "medvault-rollup" });
    const recipient = "qor1hospitalmumbai000000000000000000000demo";
    ledger.depositGrant(recipient, 1_000_000_000n);
    ledger.queueCheckpoint(sampleCheckpoint("cp-tamper"));
    ledger.queueGrantWithdrawal({
      recipient,
      denom: "uqor",
      amount: "250000000",
      milestoneRef: "M1",
    });

    const artifact = ledger.buildAndSignBatch(vault);

    const badSig = {
      ...artifact,
      anchorSignatureHex:
        (artifact.anchorSignatureHex.startsWith("aa") ? "bb" : "aa") +
        artifact.anchorSignatureHex.slice(2),
    };
    expect(verifyBatchArtifact(badSig).valid).toBe(false);

    const badRoot = {
      ...artifact,
      stateRoot: `0x${"ff".repeat(32)}`,
    };
    const rootReport = verifyBatchArtifact(badRoot);
    expect(rootReport.valid).toBe(false);
    expect(rootReport.checks.anchorSignBytesMatch).toBe(false);

    const badWRoot = {
      ...artifact,
      withdrawalsRoot: `0x${"cc".repeat(32)}`,
    };
    const wReport = verifyBatchArtifact(badWRoot);
    expect(wReport.valid).toBe(false);
    expect(wReport.checks.withdrawalsRootMatch).toBe(false);
  });
});
