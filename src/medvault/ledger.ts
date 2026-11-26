import { createHash, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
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
import { loadConfig } from "../config.js";
import type {
  BatchVerificationReport,
  ClinicalCheckpoint,
  GrantWithdrawal,
  LedgerSnapshot,
  MedVaultBatchArtifact,
  SerializedWithdrawalProof,
  VerifyArtifactOptions,
} from "./types.js";
import { validateCheckpoint, type MedVaultConfidentialStore } from "./vault.js";

const encoder = new TextEncoder();

function stripHexPrefix(value: string): string {
  return value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
}

function isHex32(value: string): boolean {
  try {
    return hexToBytes(value).length === 32;
  } catch {
    return false;
  }
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const normA = stripHexPrefix(a).toLowerCase();
  const normB = stripHexPrefix(b).toLowerCase();
  if (normA.length === 0 || normA.length !== normB.length) return false;
  return timingSafeEqual(Buffer.from(normA, "utf-8"), Buffer.from(normB, "utf-8"));
}

/**
 * Compute collision-free SHAKE-256 binary Merkle state root binding
 * prevStateRoot, withdrawalsRoot, full clinical checkpoints, and sorted balances.
 */
export function computeStateRoot(
  prevStateRoot: string,
  withdrawalsRoot: string,
  checkpoints: ClinicalCheckpoint[],
  balances: Map<string, bigint>,
): string {
  const leaves: Uint8Array[] = [
    qorehash(encoder.encode(JSON.stringify(["prev", prevStateRoot.toLowerCase()]))),
    qorehash(encoder.encode(JSON.stringify(["withdrawalsRoot", withdrawalsRoot.toLowerCase()]))),
    ...checkpoints.map((cp) =>
      qorehash(
        encoder.encode(
          JSON.stringify([
            "cp",
            cp.id,
            cp.trialId,
            cp.siteId,
            cp.phase,
            cp.patientCohortHash,
            cp.biomarkerSummary,
            cp.adverseEventsCount,
            cp.recordedAt,
          ]),
        ),
      ),
    ),
    ...Array.from(balances.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([addr, bal]) => qorehash(encoder.encode(JSON.stringify(["bal", addr, bal.toString()])))),
  ];
  const root = binaryMerkleRoot(leaves, { hashLeaves: false });
  return `0x${bytesToHex(root)}`;
}

/**
 * Deterministic L2 ledger for MedVault Rollup:
 * tracks sponsor grant balances, clinical checkpoints, ML-DSA-87 settlement
 * anchor signatures, QoreChain v2 withdrawal Merkle proofs, and durable snapshots.
 */
export class MedVaultLedger {
  readonly chainId: string;
  readonly rollupId: string;
  readonly sequencerKeys: PqcKeypair;
  private readonly balances = new Map<string, bigint>();
  private readonly pendingCheckpoints: ClinicalCheckpoint[] = [];
  private readonly pendingWithdrawals: GrantWithdrawal[] = [];
  private batchIndex: number;
  private prevStateRoot: string;

  constructor(opts?: {
    chainId?: string;
    rollupId?: string;
    sequencerKeys?: PqcKeypair;
    initialBatchIndex?: number;
    initialPrevStateRoot?: string;
    initialBalances?: Map<string, bigint>;
  }) {
    const cfg = loadConfig();
    const chainId = opts?.chainId ?? cfg.chainId;
    const rollupId = opts?.rollupId ?? cfg.rollupId;
    if (!chainId.trim()) throw new Error("chainId must be non-empty");
    if (!isValidRollupId(rollupId)) {
      throw new Error(`Invalid QoreChain rollupId: "${rollupId}"`);
    }
    const batchIndex = opts?.initialBatchIndex ?? 0;
    if (!Number.isInteger(batchIndex) || batchIndex < 0) {
      throw new Error("initialBatchIndex must be a non-negative integer");
    }
    const prevStateRoot = opts?.initialPrevStateRoot ?? `0x${"00".repeat(32)}`;
    if (!isHex32(prevStateRoot)) {
      throw new Error("initialPrevStateRoot must be a 32-byte hex string");
    }

    this.chainId = chainId;
    this.rollupId = rollupId;
    this.sequencerKeys = opts?.sequencerKeys ?? generatePqcKeypair();
    this.batchIndex = batchIndex;
    this.prevStateRoot = prevStateRoot;
    if (opts?.initialBalances) {
      for (const [addr, bal] of opts.initialBalances.entries()) {
        if (bal < 0n) throw new Error(`Negative initial balance for ${addr}`);
        this.balances.set(addr, bal);
      }
    }
  }

  get currentBatchIndex(): number {
    return this.batchIndex;
  }

  get currentPrevStateRoot(): string {
    return this.prevStateRoot;
  }

  exportSnapshot(): LedgerSnapshot {
    const balances: Record<string, string> = {};
    for (const [addr, bal] of Array.from(this.balances.entries()).sort(([a], [b]) =>
      a.localeCompare(b),
    )) {
      balances[addr] = bal.toString();
    }
    return {
      chainId: this.chainId,
      rollupId: this.rollupId,
      batchIndex: this.batchIndex,
      prevStateRoot: this.prevStateRoot,
      balances,
      savedAt: new Date().toISOString(),
    };
  }

  saveSnapshot(filePath: string): void {
    const dir = dirname(filePath);
    mkdirSync(dir, { recursive: true });
    const tmpPath = `${filePath}.tmp`;
    writeFileSync(tmpPath, JSON.stringify(this.exportSnapshot(), null, 2), "utf-8");
    renameSync(tmpPath, filePath);
  }

  static fromSnapshot(snapshot: LedgerSnapshot, sequencerKeys?: PqcKeypair): MedVaultLedger {
    const initialBalances = new Map<string, bigint>();
    for (const [addr, val] of Object.entries(snapshot.balances)) {
      initialBalances.set(addr, BigInt(val));
    }
    return new MedVaultLedger({
      chainId: snapshot.chainId,
      rollupId: snapshot.rollupId,
      sequencerKeys,
      initialBatchIndex: snapshot.batchIndex,
      initialPrevStateRoot: snapshot.prevStateRoot,
      initialBalances,
    });
  }

  static loadSnapshot(filePath: string, sequencerKeys?: PqcKeypair): MedVaultLedger {
    if (!existsSync(filePath)) {
      throw new Error(`Ledger snapshot not found at ${filePath}`);
    }
    const raw = readFileSync(filePath, "utf-8");
    const parsed = JSON.parse(raw) as LedgerSnapshot;
    return MedVaultLedger.fromSnapshot(parsed, sequencerKeys);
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
    if (!withdrawal.denom.trim()) {
      throw new Error("Withdrawal denom must be non-empty");
    }
    if (!withdrawal.milestoneRef.trim()) {
      throw new Error("Withdrawal milestoneRef must be non-empty");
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

    const stateRoot = computeStateRoot(
      this.prevStateRoot,
      withdrawalsRootHex,
      checkpoints,
      this.balances,
    );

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

/**
 * Independently verify a MedVaultBatchArtifact:
 * header, SHA3-256 ciphertext commitment, pinned sequencer identity,
 * AnchorSignBytesV2, ML-DSA-87 signature, duplicate-free v2 SHAKE-256
 * withdrawal Merkle proofs, and optional parent-batch chain continuity.
 */
export function verifyBatchArtifact(
  artifact: MedVaultBatchArtifact,
  opts?: VerifyArtifactOptions,
): BatchVerificationReport {
  const errors: string[] = [];

  if (!artifact.chainId || artifact.chainId.trim().length === 0) {
    errors.push("chainId must be non-empty");
  }
  if (!isValidRollupId(artifact.rollupId)) {
    errors.push(`Invalid rollupId: "${artifact.rollupId}"`);
  }
  if (!Number.isInteger(artifact.batchIndex) || artifact.batchIndex < 0) {
    errors.push("batchIndex must be a non-negative integer");
  }
  if (
    !Number.isInteger(artifact.txCount) ||
    artifact.txCount <= 0 ||
    artifact.txCount < artifact.withdrawals.length
  ) {
    errors.push("txCount must be a positive integer >= withdrawals.length");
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

  let trustedSequencerValid = true;
  if (opts?.expectedSequencerPubKeyHex) {
    trustedSequencerValid = constantTimeHexEqual(
      artifact.pqcPublicKeyHex,
      opts.expectedSequencerPubKeyHex,
    );
    if (!trustedSequencerValid) {
      errors.push("Sequencer public key does not match pinned trusted key");
    }
  }

  let sealedHeaderValid = false;
  let ciphertextCommitmentValid = false;
  try {
    const blobBytes = base64ToBytes(artifact.sealedBlobBase64);
    if (blobBytes.length === 0) {
      errors.push("QoreSeal batch blob cannot be empty");
    } else {
      const header = parseBatchHeader(blobBytes);
      const contextOk = header.context === artifact.rollupId;
      const indexOk = header.batchIndex === BigInt(artifact.batchIndex);
      const epochOk = header.epoch.toString() === artifact.epoch;
      if (!contextOk) errors.push("QoreSeal batch header context mismatch");
      if (!indexOk) errors.push("QoreSeal batch header batchIndex mismatch");
      if (!epochOk) errors.push("QoreSeal batch header epoch mismatch");
      sealedHeaderValid = contextOk && indexOk && epochOk;

      const actualCommit = createHash("sha3-256").update(blobBytes).digest("hex");
      ciphertextCommitmentValid = constantTimeHexEqual(actualCommit, artifact.ciphertextCommitment);
      if (!ciphertextCommitmentValid) {
        errors.push("SHA3-256 ciphertextCommitment mismatch against sealed blob");
      }
    }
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
    anchorSignBytesMatch = constantTimeHexEqual(
      bytesToHex(expectedAnchorBytes),
      artifact.anchorSignBytesHex,
    );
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
    try {
      const tree = withdrawalsTree(artifact.withdrawals, {
        rollupId: artifact.rollupId,
        version: "v2",
        chainId: artifact.chainId,
      });
      const expectedRootHex = `0x${bytesToHex(tree.root)}`;
      withdrawalsRootMatch = expectedRootHex === artifact.withdrawalsRoot.toLowerCase();
      if (!withdrawalsRootMatch) {
        errors.push("withdrawalsRoot does not match recomputed v2 SHAKE-256 withdrawals tree");
      }

      const seenIndices = new Set<number>();
      for (const p of artifact.withdrawalProofs) {
        if (
          !Number.isInteger(p.withdrawalIndex) ||
          p.withdrawalIndex < 0 ||
          p.withdrawalIndex >= artifact.withdrawals.length
        ) {
          allWithdrawalProofsValid = false;
          errors.push(`Withdrawal proof index ${p.withdrawalIndex} out of bounds`);
          continue;
        }
        if (seenIndices.has(p.withdrawalIndex)) {
          allWithdrawalProofsValid = false;
          errors.push(`Duplicate withdrawal proof for index #${p.withdrawalIndex}`);
          continue;
        }
        seenIndices.add(p.withdrawalIndex);

        const expectedWithdrawal = artifact.withdrawals[p.withdrawalIndex];
        if (
          p.recipient !== expectedWithdrawal.recipient ||
          p.denom !== expectedWithdrawal.denom ||
          p.amount !== expectedWithdrawal.amount
        ) {
          allWithdrawalProofsValid = false;
          errors.push(
            `Withdrawal proof #${p.withdrawalIndex} payload does not match batch withdrawal entry`,
          );
          continue;
        }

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
            errors.push(
              `Withdrawal proof #${p.withdrawalIndex} failed SHAKE-256 Merkle verification`,
            );
          }
        } catch {
          allWithdrawalProofsValid = false;
          errors.push(`Withdrawal proof #${p.withdrawalIndex} malformed`);
        }
      }
    } catch (err) {
      withdrawalsRootMatch = false;
      allWithdrawalProofsValid = false;
      errors.push(
        `Withdrawals tree construction failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  let chainContinuityValid = true;
  if (opts?.previousArtifact) {
    const prev = opts.previousArtifact;
    if (artifact.chainId !== prev.chainId) {
      chainContinuityValid = false;
      errors.push("Chain continuity broken: chainId mismatch with previous batch");
    }
    if (artifact.rollupId !== prev.rollupId) {
      chainContinuityValid = false;
      errors.push("Chain continuity broken: rollupId mismatch with previous batch");
    }
    if (artifact.batchIndex !== prev.batchIndex + 1) {
      chainContinuityValid = false;
      errors.push(
        `Chain continuity broken: expected batchIndex ${prev.batchIndex + 1}, got ${artifact.batchIndex}`,
      );
    }
    if (!constantTimeHexEqual(artifact.prevStateRoot, prev.stateRoot)) {
      chainContinuityValid = false;
      errors.push("Chain continuity broken: prevStateRoot does not match previous stateRoot");
    }
    try {
      if (BigInt(artifact.epoch) < BigInt(prev.epoch)) {
        chainContinuityValid = false;
        errors.push("Chain continuity broken: QoreSeal epoch rolled backwards");
      }
    } catch {
      chainContinuityValid = false;
      errors.push("Chain continuity broken: invalid epoch format");
    }
  }

  return {
    valid:
      errors.length === 0 &&
      sealedHeaderValid &&
      ciphertextCommitmentValid &&
      trustedSequencerValid &&
      signatureValid &&
      anchorSignBytesMatch &&
      withdrawalsRootMatch &&
      allWithdrawalProofsValid &&
      chainContinuityValid,
    checks: {
      signatureValid,
      anchorSignBytesMatch,
      ciphertextCommitmentValid,
      withdrawalsRootMatch,
      allWithdrawalProofsValid,
      sealedHeaderValid,
      trustedSequencerValid,
      chainContinuityValid,
    },
    errors,
  };
}
