import {
  EpochKeyManager,
  PrivateBatchCodec,
  envelopeFromText,
  envelopeToText,
  generateSealKeys,
  open,
  openBatch,
  recipientOf,
  seal,
  validateMlkemPublicKey,
  type EpochRotation,
  type SealKeyPair,
  type SealRecipient,
  type SealedBatch,
} from "@qorechain/qoreseal";
import type { ClinicalCheckpoint } from "./types.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Manages post-quantum confidentiality for MedVault clinical trial records
 * using ML-KEM-1024 multi-recipient envelopes and epoch-rotated group keys.
 */
export class MedVaultConfidentialStore {
  readonly chainId: string;
  readonly rollupId: string;
  readonly epochManager: EpochKeyManager;
  private readonly codec: PrivateBatchCodec;

  constructor(chainId = "qorechain-diana", rollupId = "medvault-rollup") {
    this.chainId = chainId;
    this.rollupId = rollupId;
    this.epochManager = new EpochKeyManager({
      chainId,
      purpose: `medvault-epoch:${rollupId}`,
      mode: "hybrid",
    });
    this.codec = new PrivateBatchCodec(rollupId, this.epochManager);
  }

  static createMemberKeys(): SealKeyPair {
    return generateSealKeys();
  }

  static toRecipient(keys: SealKeyPair): SealRecipient {
    validateMlkemPublicKey(keys.mlkemPublicKey);
    return recipientOf(keys);
  }

  registerMember(memberId: string, keys: SealKeyPair): EpochRotation {
    const recipient = MedVaultConfidentialStore.toRecipient(keys);
    return this.epochManager.addMember(memberId, recipient);
  }

  revokeMember(memberId: string): EpochRotation {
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
