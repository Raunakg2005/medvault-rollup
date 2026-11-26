import {
  EpochKeyManager,
  PrivateBatchCodec,
  envelopeFromText,
  envelopeToText,
  generateSealKeys,
  open,
  openBatch,
  parseBatchHeader,
  recipientOf,
  seal,
  validateMlkemPublicKey,
  type BatchHeader,
  type EpochRotation,
  type SealKeyPair,
  type SealRecipient,
  type SealedBatch,
} from "@qorechain/qoreseal";
import { loadConfig } from "../config.js";
import type { ClinicalCheckpoint } from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function assertNonEmpty(value: string, fieldName: string): void {
  if (!value || value.trim().length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
}

export function validateCheckpoint(checkpoint: ClinicalCheckpoint): void {
  assertNonEmpty(checkpoint.id, "checkpoint.id");
  assertNonEmpty(checkpoint.trialId, "checkpoint.trialId");
  assertNonEmpty(checkpoint.siteId, "checkpoint.siteId");
  assertNonEmpty(checkpoint.patientCohortHash, "checkpoint.patientCohortHash");
  assertNonEmpty(checkpoint.biomarkerSummary, "checkpoint.biomarkerSummary");
  if (!Number.isInteger(checkpoint.adverseEventsCount) || checkpoint.adverseEventsCount < 0) {
    throw new Error("checkpoint.adverseEventsCount must be a non-negative integer");
  }
}

/**
 * Manages post-quantum confidentiality for MedVault clinical trial records
 * using ML-KEM-1024 multi-recipient envelopes and epoch-rotated group keys.
 */
export class MedVaultConfidentialStore {
  readonly chainId: string;
  readonly rollupId: string;
  readonly epochManager: EpochKeyManager;
  private readonly codec: PrivateBatchCodec;

  constructor(chainId?: string, rollupId?: string) {
    const cfg = loadConfig();
    const resolvedChainId = chainId ?? cfg.chainId;
    const resolvedRollupId = rollupId ?? cfg.rollupId;
    assertNonEmpty(resolvedChainId, "chainId");
    assertNonEmpty(resolvedRollupId, "rollupId");
    this.chainId = resolvedChainId;
    this.rollupId = resolvedRollupId;
    this.epochManager = new EpochKeyManager({
      chainId: resolvedChainId,
      purpose: `medvault-epoch:${resolvedRollupId}`,
      mode: "hybrid",
    });
    this.codec = new PrivateBatchCodec(resolvedRollupId, this.epochManager);
  }

  static createMemberKeys(): SealKeyPair {
    return generateSealKeys();
  }

  static toRecipient(keys: SealKeyPair): SealRecipient {
    validateMlkemPublicKey(keys.mlkemPublicKey);
    return recipientOf(keys);
  }

  static inspectSealedBatchHeader(blob: Uint8Array): BatchHeader {
    if (!blob || blob.length === 0) {
      throw new Error("Sealed batch blob cannot be empty");
    }
    return parseBatchHeader(blob);
  }

  registerMember(memberId: string, keys: SealKeyPair): EpochRotation {
    assertNonEmpty(memberId, "memberId");
    const recipient = MedVaultConfidentialStore.toRecipient(keys);
    return this.epochManager.addMember(memberId, recipient);
  }

  revokeMember(memberId: string): EpochRotation {
    assertNonEmpty(memberId, "memberId");
    return this.epochManager.removeMember(memberId);
  }

  get currentEpoch(): bigint {
    return this.epochManager.epoch;
  }

  get members(): string[] {
    return this.epochManager.members();
  }

  /**
   * Seal a single clinical trial checkpoint directly to authorized recipients
   * (e.g. Hospital + Regulator + Auditor) using ML-KEM-1024 + X25519 hybrid mode.
   */
  sealCheckpoint(
    checkpoint: ClinicalCheckpoint,
    recipients: SealRecipient[],
  ): { binary: Uint8Array; text: string } {
    validateCheckpoint(checkpoint);
    if (!recipients || recipients.length === 0) {
      throw new Error("At least one SealRecipient is required");
    }
    const plaintext = encoder.encode(JSON.stringify(checkpoint));
    const aad = encoder.encode(`${this.chainId}|${this.rollupId}|${checkpoint.trialId}`);
    const binary = seal({
      chainId: this.chainId,
      purpose: "clinical-checkpoint",
      recipients,
      plaintext,
      aad,
      mode: "hybrid",
    });
    return { binary, text: envelopeToText(binary) };
  }

  /** Decrypt a sealed clinical checkpoint with a recipient's SealKeyPair. */
  openCheckpoint(
    envelope: Uint8Array | string,
    keys: SealKeyPair,
    trialId: string,
  ): ClinicalCheckpoint {
    assertNonEmpty(trialId, "trialId");
    const bytes = typeof envelope === "string" ? envelopeFromText(envelope) : envelope;
    const aad = encoder.encode(`${this.chainId}|${this.rollupId}|${trialId}`);
    const pt = open({
      chainId: this.chainId,
      purpose: "clinical-checkpoint",
      envelope: bytes,
      keys,
      aad,
    });
    return JSON.parse(decoder.decode(pt)) as ClinicalCheckpoint;
  }

  /** Encrypt an entire clinical batch under the active epoch key. */
  sealBatchBlob(batchIndex: number, checkpoints: ClinicalCheckpoint[]): SealedBatch {
    if (!Number.isInteger(batchIndex) || batchIndex < 0) {
      throw new Error("batchIndex must be a non-negative integer");
    }
    for (const cp of checkpoints) {
      validateCheckpoint(cp);
    }
    const payload = encoder.encode(JSON.stringify(checkpoints));
    return this.codec.seal(batchIndex, payload);
  }

  /** Decrypt a sealed batch blob using an explicit epoch key or the store manager. */
  openBatchBlob(
    blob: Uint8Array,
    epochKey?: { epoch: bigint; key: Uint8Array },
  ): ClinicalCheckpoint[] {
    const opened = openBatch({
      blob,
      keys: epochKey ? [epochKey] : this.epochManager,
    });
    return JSON.parse(decoder.decode(opened.data)) as ClinicalCheckpoint[];
  }
}
