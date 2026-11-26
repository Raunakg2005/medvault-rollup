import {
  anchorSignBytesV2,
  base64ToBytes,
  binaryMerkleRoot,
  bytesToBase64,
  bytesToHex,
  generatePqcKeypair,
  hexToBytes,
  isValidRollupId,
  pqcSign,
  pqcVerify,
  qorehash,
  verifyBinaryMerkleProof,
  withdrawalLeafV2,
  withdrawalsTree,
  type PqcKeypair,
} from "@qorechain/rdk";
import { parseBatchHeader } from "@qorechain/qoreseal";
import type {
  BatchVerificationReport,
  ClinicalCheckpoint,
  GrantWithdrawal,
  MedVaultBatchArtifact,
  SerializedWithdrawalProof,
} from "./types.js";
import { validateCheckpoint, type MedVaultConfidentialStore } from "./vault.js";

const encoder = new TextEncoder();

function isHex32(value: string): boolean {
  try {
    return hexToBytes(value).length === 32;
  } catch {
    return false;
  }
}

export function computeStateRoot(
  prevStateRoot: string,
  checkpoints: ClinicalCheckpoint[],
  balances: Map<string, bigint>,
): string {
  const leaves: Uint8Array[] = [
    qorehash(encoder.encode(`prev:${prevStateRoot.toLowerCase()}`)),
    ...checkpoints.map((cp) =>
      qorehash(
        encoder.encode(
          `${cp.id}|${cp.trialId}|${cp.siteId}|${cp.phase}|${cp.patientCohortHash}|${cp.adverseEventsCount}|${cp.recordedAt}`,
        ),
      ),
    ),
    ...Array.from(balances.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([addr, bal]) => qorehash(encoder.encode(`bal:${addr}:${bal.toString()}`))),
  ];
  const root = binaryMerkleRoot(leaves, { hashLeaves: false });
  return `0x${bytesToHex(root)}`;
}

/**
 * Deterministic L2 ledger for MedVault Rollup:
 * tracks sponsor grant balances, clinical checkpoints, ML-DSA-87 settlement
 * anchor signatures, and QoreChain v2 withdrawal Merkle proofs.
 */
export class MedVaultLedger {
  readonly chainId: string;
  readonly rollupId: string;
  readonly sequencerKeys: PqcKeypair;
  private readonly balances = new Map<string, bigint>();
  private readonly pendingCheckpoints: ClinicalCheckpoint[] = [];
  private readonly pendingWithdrawals: GrantWithdrawal[] = [];
  private batchIndex = 0;
  private prevStateRoot = `0x${"00".repeat(32)}`;

  constructor(opts?: {
    chainId?: string;
    rollupId?: string;
    sequencerKeys?: PqcKeypair;
  }) {
    const chainId = opts?.chainId ?? "qorechain-diana";
    const rollupId = opts?.rollupId ?? "medvault-rollup";
    if (!chainId.trim()) throw new Error("chainId must be non-empty");
    if (!isValidRollupId(rollupId)) {
      throw new Error(`Invalid QoreChain rollupId: "${rollupId}"`);
    }
    this.chainId = chainId;
    this.rollupId = rollupId;
    this.sequencerKeys = opts?.sequencerKeys ?? generatePqcKeypair();
  }

  depositGrant(recipient: string, amountUqor: bigint): bigint {
    if (!recipient.trim()) throw new Error("Recipient address must be non-empty");
    if (amountUqor <= 0n) throw new Error("Deposit amount must be positive");
    const next = (this.balances.get(recipient) ?? 0n) + amountUqor;
    this.balances.set(recipient, next);
    return next;
  }

  balanceOf(recipient: string): bigint {
    return this.balances.get(recipient) ?? 0n;
  }

  queueCheckpoint(cp: ClinicalCheckpoint): void {
    validateCheckpoint(cp);
    this.pendingCheckpoints.push(cp);
  }

  queueGrantWithdrawal(withdrawal: GrantWithdrawal): void {
    if (!withdrawal.recipient.trim()) {
      throw new Error("Withdrawal recipient must be non-empty");
    }
    const amt = BigInt(withdrawal.amount);
    const current = this.balanceOf(withdrawal.recipient);
    if (amt <= 0n) throw new Error("Withdrawal amount must be positive");
    if (current < amt) {
      throw new Error(
        `Insufficient rollup grant balance for ${withdrawal.recipient}: have ${current}, need ${amt}`,
      );
    }
    this.balances.set(withdrawal.recipient, current - amt);
    this.pendingWithdrawals.push(withdrawal);
  }

  buildAndSignBatch(vault: MedVaultConfidentialStore): MedVaultBatchArtifact {
    const idx = this.batchIndex;
    const checkpoints = this.pendingCheckpoints.splice(0, this.pendingCheckpoints.length);
    const withdrawals = this.pendingWithdrawals.splice(0, this.pendingWithdrawals.length);

    if (checkpoints.length === 0 && withdrawals.length === 0) {
      throw new Error("Cannot build an empty MedVault batch");
    }

    const sealedBatch = vault.sealBatchBlob(idx, checkpoints);
    const ciphertextCommitHex = bytesToHex(sealedBatch.ciphertextCommitment);
    const plaintextCommitHex = bytesToHex(sealedBatch.plaintextCommitment);

    const stateRoot = computeStateRoot(this.prevStateRoot, checkpoints, this.balances);

    let withdrawalsRootHex = `0x${"00".repeat(32)}`;
    const withdrawalProofs: SerializedWithdrawalProof[] = [];

    if (withdrawals.length > 0) {
      const tree = withdrawalsTree(withdrawals, {
        rollupId: this.rollupId,
        version: "v2",
        chainId: this.chainId,
      });
      withdrawalsRootHex = `0x${bytesToHex(tree.root)}`;
      withdrawals.forEach((w, wIdx) => {
        const proof = tree.proof(wIdx);
        withdrawalProofs.push({
          withdrawalIndex: wIdx,
          recipient: w.recipient,
          denom: w.denom,
          amount: w.amount,
          leafHex: bytesToHex(tree.leaves[wIdx]),
          siblingsHex: proof.proof.map((s) => bytesToHex(s)),
          withdrawalsRootHex: bytesToHex(proof.withdrawalsRoot),
        });
      });
    }

    const txCount = checkpoints.length + withdrawals.length;
    const anchorBytes = anchorSignBytesV2({
      chainId: this.chainId,
      layerId: this.rollupId,
      layerHeight: idx,
      stateRoot,
      validatorSetHash: ciphertextCommitHex,
      transactionCount: txCount,
      compressedStateProof: "",
    });
    const anchorSig = pqcSign(this.sequencerKeys.secretKey, anchorBytes);

    const artifact: MedVaultBatchArtifact = {
      chainId: this.chainId,
      rollupId: this.rollupId,
      batchIndex: idx,
      prevStateRoot: this.prevStateRoot,
      stateRoot,
      withdrawalsRoot: withdrawalsRootHex,
      txCount,
      epoch: sealedBatch.epoch.toString(),
      ciphertextCommitment: ciphertextCommitHex,
      plaintextCommitment: plaintextCommitHex,
      sealedBlobBase64: bytesToBase64(sealedBatch.blob),
      anchorSignBytesHex: bytesToHex(anchorBytes),
      anchorSignatureHex: bytesToHex(anchorSig),
      pqcPublicKeyHex: bytesToHex(this.sequencerKeys.publicKey),
      withdrawals,
      withdrawalProofs,
      createdAt: new Date().toISOString(),
    };

    this.prevStateRoot = stateRoot;
    this.batchIndex += 1;
    return artifact;
  }
}

/** Independently verify a MedVaultBatchArtifact (header, signatures, anchor bytes, withdrawal proofs). */
export function verifyBatchArtifact(artifact: MedVaultBatchArtifact): BatchVerificationReport {
  const errors: string[] = [];

  if (!isValidRollupId(artifact.rollupId)) {
    errors.push(`Invalid rollupId: "${artifact.rollupId}"`);
  }
  if (!isHex32(artifact.prevStateRoot)) {
    errors.push("prevStateRoot must be a 32-byte hex string");
  }
  if (!isHex32(artifact.stateRoot)) {
    errors.push("stateRoot must be a 32-byte hex string");
  }
  if (!isHex32(artifact.withdrawalsRoot)) {
    errors.push("withdrawalsRoot must be a 32-byte hex string");
  }

  let sealedHeaderValid = false;
  try {
    const blobBytes = base64ToBytes(artifact.sealedBlobBase64);
    const header = parseBatchHeader(blobBytes);
    const contextOk = header.context === artifact.rollupId;
    const indexOk = header.batchIndex === BigInt(artifact.batchIndex);
    const epochOk = header.epoch.toString() === artifact.epoch;
    if (!contextOk) errors.push("QoreSeal batch header context mismatch");
    if (!indexOk) errors.push("QoreSeal batch header batchIndex mismatch");
    if (!epochOk) errors.push("QoreSeal batch header epoch mismatch");
    sealedHeaderValid = contextOk && indexOk && epochOk;
  } catch (err) {
    errors.push(`Invalid QoreSeal batch blob: ${err instanceof Error ? err.message : String(err)}`);
  }

  let anchorSignBytesMatch = false;
  let expectedAnchorBytes: Uint8Array | undefined;
  try {
    expectedAnchorBytes = anchorSignBytesV2({
      chainId: artifact.chainId,
      layerId: artifact.rollupId,
      layerHeight: artifact.batchIndex,
      stateRoot: artifact.stateRoot,
      validatorSetHash: artifact.ciphertextCommitment,
      transactionCount: artifact.txCount,
      compressedStateProof: "",
    });
    anchorSignBytesMatch =
      bytesToHex(expectedAnchorBytes) === artifact.anchorSignBytesHex.toLowerCase();
  } catch {
    anchorSignBytesMatch = false;
  }
  if (!anchorSignBytesMatch) {
    errors.push("Canonical anchorSignBytesV2 mismatch against batch header fields");
  }

  let signatureValid = false;
  if (expectedAnchorBytes && expectedAnchorBytes.length > 0) {
    try {
      signatureValid = pqcVerify(
        hexToBytes(artifact.pqcPublicKeyHex),
        expectedAnchorBytes,
        hexToBytes(artifact.anchorSignatureHex),
      );
    } catch {
      signatureValid = false;
    }
  }
  if (!signatureValid) {
    errors.push("ML-DSA-87 anchor signature verification failed");
  }

  let withdrawalsRootMatch = true;
  let allWithdrawalProofsValid = true;

  if (artifact.withdrawalProofs.length !== artifact.withdrawals.length) {
    allWithdrawalProofsValid = false;
    errors.push("withdrawalProofs length does not match withdrawals length");
  }

  if (artifact.withdrawals.length > 0) {
    const tree = withdrawalsTree(artifact.withdrawals, {
      rollupId: artifact.rollupId,
      version: "v2",
      chainId: artifact.chainId,
    });
    const expectedRootHex = `0x${bytesToHex(tree.root)}`;
    withdrawalsRootMatch =
      expectedRootHex === artifact.withdrawalsRoot.toLowerCase();
    if (!withdrawalsRootMatch) {
      errors.push("withdrawalsRoot does not match recomputed v2 SHAKE-256 withdrawals tree");
    }

    for (const p of artifact.withdrawalProofs) {
      try {
        const leaf = withdrawalLeafV2(artifact.chainId, {
          rollupId: artifact.rollupId,
          withdrawalIndex: p.withdrawalIndex,
          recipient: p.recipient,
          denom: p.denom,
          amount: p.amount,
        });
        const ok = verifyBinaryMerkleProof(
          leaf,
          p.withdrawalIndex,
          p.siblingsHex.map((s) => hexToBytes(s)),
          tree.root,
          { hashLeaves: false },
        );
        if (!ok) {
          allWithdrawalProofsValid = false;
          errors.push(`Withdrawal proof #${p.withdrawalIndex} failed SHAKE-256 Merkle verification`);
        }
      } catch {
        allWithdrawalProofsValid = false;
        errors.push(`Withdrawal proof #${p.withdrawalIndex} malformed`);
      }
    }
  }

  return {
    valid:
      errors.length === 0 &&
      sealedHeaderValid &&
      signatureValid &&
      anchorSignBytesMatch &&
      withdrawalsRootMatch &&
      allWithdrawalProofsValid,
    checks: {
      signatureValid,
      anchorSignBytesMatch,
      withdrawalsRootMatch,
      allWithdrawalProofsValid,
      sealedHeaderValid,
    },
    errors,
  };
}
