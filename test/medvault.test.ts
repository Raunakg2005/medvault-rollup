import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { MedVaultLedger, verifyBatchArtifact } from "../src/medvault/ledger.js";
import { MedVaultConfidentialStore } from "../src/medvault/vault.js";
import type { ClinicalCheckpoint } from "../src/medvault/types.js";
import { createMedVaultServer } from "../src/server.js";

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

    const batch1 = vault.sealBatchBlob(0, [sampleCheckpoint("cp-epoch-2")]);
    const epoch2Key = vault.epochManager.currentKey;
    const openedByTemp = vault.openBatchBlob(batch1.blob, epoch2Key);
    expect(openedByTemp).toHaveLength(1);

    // Revoke temp site -> rotates to epoch 4 (initial 1 -> +hospital 2 -> +temp-site 3 -> -temp-site 4)
    const revokeRotation = vault.revokeMember("temp-site");
    expect(revokeRotation.epoch).toBe(4n);
    expect(vault.members).toEqual(["hospital"]);

    const batch2 = vault.sealBatchBlob(1, [sampleCheckpoint("cp-epoch-3")]);
    expect(() => vault.openBatchBlob(batch2.blob, epoch2Key)).toThrow();
    const openedByHospital = vault.openBatchBlob(batch2.blob);
    expect(openedByHospital[0]?.id).toBe("cp-epoch-3");
  });

  it("chains multiple batches and verifies multi-leaf SHAKE-256 withdrawal Merkle proofs", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    vault.registerMember("hospital", MedVaultConfidentialStore.createMemberKeys());

    const ledger = new MedVaultLedger({ chainId: "qorechain-diana", rollupId: "medvault-rollup" });
    const siteA = "qor1siteaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0001";
    const siteB = "qor1sitebbbbbbbbbbbbbbbbbbbbbbbbbbbbb0002";
    ledger.depositGrant(siteA, 2_000_000_000n);
    ledger.depositGrant(siteB, 1_500_000_000n);

    ledger.queueCheckpoint(sampleCheckpoint("cp-1"));
    ledger.queueGrantWithdrawal({ recipient: siteA, denom: "uqor", amount: "400000000", milestoneRef: "M1-A" });
    ledger.queueGrantWithdrawal({ recipient: siteB, denom: "uqor", amount: "500000000", milestoneRef: "M1-B" });

    const batch0 = ledger.buildAndSignBatch(vault);
    const report0 = verifyBatchArtifact(batch0);
    expect(report0.valid).toBe(true);
    expect(report0.checks.sealedHeaderValid).toBe(true);
    expect(batch0.withdrawalProofs).toHaveLength(2);
    expect(batch0.withdrawalProofs[0]?.siblingsHex.length).toBeGreaterThan(0);

    // Chain batch 1 -> prevStateRoot must equal batch0.stateRoot
    ledger.queueCheckpoint(sampleCheckpoint("cp-2"));
    const batch1 = ledger.buildAndSignBatch(vault);
    expect(batch1.batchIndex).toBe(1);
    expect(batch1.prevStateRoot).toBe(batch0.stateRoot);
    expect(verifyBatchArtifact(batch1).valid).toBe(true);
  });

  it("rejects empty batches, invalid rollup IDs, and insufficient grant withdrawals", () => {
    const vault = new MedVaultConfidentialStore("qorechain-diana", "medvault-rollup");
    vault.registerMember("hospital", MedVaultConfidentialStore.createMemberKeys());

    expect(() => new MedVaultLedger({ rollupId: "INVALID/ID" })).toThrow();

    const ledger = new MedVaultLedger({ chainId: "qorechain-diana", rollupId: "medvault-rollup" });
    expect(() => ledger.buildAndSignBatch(vault)).toThrow(/empty/i);
    expect(() =>
      ledger.queueGrantWithdrawal({
        recipient: "qor1empty0000000000000000000000000000000",
        denom: "uqor",
        amount: "1000000",
        milestoneRef: "M1",
      }),
    ).toThrow(/Insufficient/);
  });

  it("detects stateRoot, withdrawalsRoot, QoreSeal epoch, and ML-DSA-87 signature tampering", () => {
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

    const badRoot = { ...artifact, stateRoot: `0x${"ff".repeat(32)}` };
    const rootReport = verifyBatchArtifact(badRoot);
    expect(rootReport.valid).toBe(false);
    expect(rootReport.checks.anchorSignBytesMatch).toBe(false);

    const badWRoot = { ...artifact, withdrawalsRoot: `0x${"cc".repeat(32)}` };
    const wReport = verifyBatchArtifact(badWRoot);
    expect(wReport.valid).toBe(false);
    expect(wReport.checks.withdrawalsRootMatch).toBe(false);

    const badEpoch = { ...artifact, epoch: "999" };
    const eReport = verifyBatchArtifact(badEpoch);
    expect(eReport.valid).toBe(false);
    expect(eReport.checks.sealedHeaderValid).toBe(false);
  });

  it("serves MedVault HTTP API with security headers, verification endpoint, and 404 handling", async () => {
    const server = createMedVaultServer();
    await new Promise<void>((resolveListen) => server.listen(0, resolveListen));
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      const healthRes = await fetch(`${base}/api/health`);
      expect(healthRes.status).toBe(200);
      expect(healthRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(healthRes.headers.get("x-frame-options")).toBe("DENY");
      const healthJson = (await healthRes.json()) as { ok: boolean; rollupId: string };
      expect(healthJson.ok).toBe(true);
      expect(healthJson.rollupId).toBe("medvault-rollup");

      const demoRes = await fetch(`${base}/api/demo`, { method: "POST" });
      expect(demoRes.status).toBe(200);
      const demoJson = (await demoRes.json()) as { ok: boolean; artifact: unknown };
      expect(demoJson.ok).toBe(true);

      const verifyRes = await fetch(`${base}/api/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(demoJson.artifact),
      });
      expect(verifyRes.status).toBe(200);
      const verifyJson = (await verifyRes.json()) as { valid: boolean };
      expect(verifyJson.valid).toBe(true);

      const notFoundRes = await fetch(`${base}/api/unknown`);
      expect(notFoundRes.status).toBe(404);
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });
});
