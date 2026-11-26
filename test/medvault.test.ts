import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bytesToHex } from "@qorechain/rdk";
import { custom } from "viem";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";
import { getEvmEngineTelemetry } from "../src/medvault/evm-bridge.js";
import {
  MedVaultLedger,
  computeStateRoot,
  verifyBatchArtifact,
} from "../src/medvault/ledger.js";
import { MedVaultConfidentialStore } from "../src/medvault/vault.js";
import type { ClinicalCheckpoint } from "../src/medvault/types.js";
import { createMedVaultServer } from "../src/server.js";

function sampleCheckpoint(id = "cp-test-1", biomarkerSummary = "Cohort A positive delta"): ClinicalCheckpoint {
  return {
    id,
    trialId: "ONCO-2026-IND",
    siteId: "hospital-mumbai",
    phase: "Phase III",
    patientCohortHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    biomarkerSummary,
    adverseEventsCount: 0,
    recordedAt: "2026-11-26T16:00:00.000Z",
  };
}

describe("MedVault Rollup post-quantum confidentiality and settlement", () => {
  it("loads validated zero-hardcoding runtime config from env overrides", () => {
    const cfg = loadConfig({
      QORE_NETWORK: "mainnet",
      QORE_ROLLUP_ID: "medvault-prod",
      MEDVAULT_PORT: "4100",
      MEDVAULT_RATE_LIMIT_MAX: "120",
      MEDVAULT_DEMO_DEPOSIT_UQOR: "2500000000",
    });
    expect(cfg.chainId).toBe("qorechain-vladi");
    expect(cfg.rollupId).toBe("medvault-prod");
    expect(cfg.server.port).toBe(4100);
    expect(cfg.server.rateLimitMax).toBe(120);
    expect(cfg.demo.depositUqor).toBe(2_500_000_000n);
    expect(() => loadConfig({ QORE_NETWORK: "invalidnet" })).toThrow();
  });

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

  it("binds withdrawalsRoot and canonical checkpoints cleanly into computeStateRoot", () => {
    const prev = `0x${"00".repeat(32)}`;
    const bal = new Map<string, bigint>([["qor1a", 100n]]);
    const r1 = computeStateRoot(prev, `0x${"11".repeat(32)}`, [sampleCheckpoint("cp-1", "delta A")], bal);
    const r2 = computeStateRoot(prev, `0x${"22".repeat(32)}`, [sampleCheckpoint("cp-1", "delta A")], bal);
    const r3 = computeStateRoot(prev, `0x${"11".repeat(32)}`, [sampleCheckpoint("cp-1", "delta B")], bal);
    expect(r1).not.toBe(r2);
    expect(r1).not.toBe(r3);

    // Pipe delimiter injection attempt produces distinct root
    const cInjA: ClinicalCheckpoint = { ...sampleCheckpoint("a|b", "c") };
    const cInjB: ClinicalCheckpoint = { ...sampleCheckpoint("a", "c"), trialId: "b|ONCO-2026-IND" };
    expect(
      computeStateRoot(prev, `0x${"11".repeat(32)}`, [cInjA], bal),
    ).not.toBe(computeStateRoot(prev, `0x${"11".repeat(32)}`, [cInjB], bal));
  });

  it("chains multiple batches, persists durable snapshots, and verifies multi-leaf withdrawal proofs", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "medvault-snap-"));
    try {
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
      const pinnedPub = bytesToHex(ledger.sequencerKeys.publicKey);
      const report0 = verifyBatchArtifact(batch0, { expectedSequencerPubKeyHex: pinnedPub });
      expect(report0.valid).toBe(true);
      expect(report0.checks.trustedSequencerValid).toBe(true);
      expect(report0.checks.ciphertextCommitmentValid).toBe(true);
      expect(batch0.withdrawalProofs).toHaveLength(2);

      // Persist snapshot and reload on simulated restart with same sequencer keypair
      const snapPath = join(tmpDir, "ledger-state.json");
      ledger.saveSnapshot(snapPath);
      const restored = MedVaultLedger.loadSnapshot(snapPath, ledger.sequencerKeys);
      expect(restored.currentBatchIndex).toBe(1);
      expect(restored.currentPrevStateRoot).toBe(batch0.stateRoot);
      expect(restored.balanceOf(siteA)).toBe(1_600_000_000n);

      restored.queueCheckpoint(sampleCheckpoint("cp-2"));
      const batch1 = restored.buildAndSignBatch(vault);
      const report1 = verifyBatchArtifact(batch1, {
        expectedSequencerPubKeyHex: pinnedPub,
        previousArtifact: batch0,
      });
      expect(report1.valid).toBe(true);
      expect(report1.checks.chainContinuityValid).toBe(true);

      // Broken chain continuity fails cleanly
      const brokenContinuity = verifyBatchArtifact(batch1, {
        previousArtifact: { ...batch0, stateRoot: `0x${"ee".repeat(32)}` },
      });
      expect(brokenContinuity.valid).toBe(false);
      expect(brokenContinuity.checks.chainContinuityValid).toBe(false);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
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

  it("detects rogue sequencer key, stateRoot, withdrawalsRoot, duplicate proofs, and signature tampering", () => {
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

    // Pinned sequencer key check catches a self-signed artifact from a rogue keypair
    const rogueReport = verifyBatchArtifact(artifact, {
      expectedSequencerPubKeyHex: "bb".repeat(32),
    });
    expect(rogueReport.valid).toBe(false);
    expect(rogueReport.checks.trustedSequencerValid).toBe(false);

    // Duplicate proof index attempt
    const dupArtifact = {
      ...artifact,
      withdrawals: [artifact.withdrawals[0]!, artifact.withdrawals[0]!],
      withdrawalProofs: [artifact.withdrawalProofs[0]!, artifact.withdrawalProofs[0]!],
    };
    const dupReport = verifyBatchArtifact(dupArtifact);
    expect(dupReport.valid).toBe(false);
    expect(dupReport.checks.allWithdrawalProofsValid).toBe(false);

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

  it("enforces HTTP server auth, payload size/schema limits, rate limiting, and metrics", async () => {
    const server = createMedVaultServer({
      apiToken: "test-secret-token",
      maxBodyBytes: 512,
      rateLimitMax: 4,
      rateLimitWindowMs: 60_000,
    });
    await new Promise<void>((resolveListen) => server.listen(0, resolveListen));
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      const healthRes = await fetch(`${base}/api/health`);
      expect(healthRes.status).toBe(200);
      expect(healthRes.headers.get("x-content-type-options")).toBe("nosniff");
      expect(healthRes.headers.get("x-frame-options")).toBe("DENY");

      // 1. Missing bearer token -> 401
      const unauthRes = await fetch(`${base}/api/demo`, { method: "POST" });
      expect(unauthRes.status).toBe(401);

      // 2. Malformed schema -> 400
      const badSchemaRes = await fetch(`${base}/api/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-secret-token",
        },
        body: JSON.stringify({ chainId: "qorechain-diana" }),
      });
      expect(badSchemaRes.status).toBe(400);

      // 3. Oversized body -> 413
      const tooBigRes = await fetch(`${base}/api/verify`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-secret-token",
        },
        body: "x".repeat(700),
      });
      expect(tooBigRes.status).toBe(413);

      // 4. Valid authenticated demo call (4th POST hit)
      const demoRes = await fetch(`${base}/api/demo`, {
        method: "POST",
        headers: { Authorization: "Bearer test-secret-token" },
      });
      expect(demoRes.status).toBe(200);

      // 5. 5th POST hits sliding window rate limit -> 429
      const limitedRes = await fetch(`${base}/api/demo`, {
        method: "POST",
        headers: { Authorization: "Bearer test-secret-token" },
      });
      expect(limitedRes.status).toBe(429);
      expect(limitedRes.headers.get("retry-after")).toBeTruthy();

      // 6. Prometheus metrics exposed cleanly
      const metricsRes = await fetch(`${base}/metrics`);
      expect(metricsRes.status).toBe(200);
      const metricsTxt = await metricsRes.text();
      expect(metricsTxt).toContain("medvault_requests_total");
      expect(metricsTxt).toContain("medvault_rate_limited_total 1");
    } finally {
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    }
  });

  it("queries QoreChain EVM Engine telemetry & precompiles via @qorechain/evm", async () => {
    const mockTransport = custom({
      async request({ method }: { method: string }) {
        if (method === "eth_chainId") return "0x15b38";
        if (method === "eth_blockNumber") return "0xa4c920";
        if (method === "eth_gasPrice") return "0x3b9aca00";
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    });
    const evm = await getEvmEngineTelemetry({ transport: mockTransport });
    expect(evm.connected).toBe(true);
    expect(evm.evmChainId).toBe(0x15b38);
    expect(evm.evmChainIdHex).toBe("0x15b38");
    expect(evm.latestEvmBlock).toBe(String(0xa4c920));
    expect(evm.gasPriceWei).toBe(String(0x3b9aca00));
    expect(evm.precompiles.pqcVerify).toMatch(/^0x0+a01$/i);

    const failingTransport = custom({
      async request() {
        throw new Error("EVM node unreachable");
      },
    });
    const offline = await getEvmEngineTelemetry({ transport: failingTransport });
    expect(offline.connected).toBe(false);
    expect(offline.error?.length).toBeGreaterThan(0);
  });
});
