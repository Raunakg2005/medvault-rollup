export interface ClinicalCheckpoint {
  id: string;
  trialId: string;
  siteId: string;
  phase: "Phase I" | "Phase II" | "Phase III" | "Post-Market";
  patientCohortHash: string;
  biomarkerSummary: string;
  adverseEventsCount: number;
  recordedAt: string;
}

export interface GrantWithdrawal {
  recipient: string;
  denom: string;
  amount: string;
  milestoneRef: string;
}

export interface SerializedWithdrawalProof {
  withdrawalIndex: number;
  recipient: string;
  denom: string;
  amount: string;
  leafHex: string;
  siblingsHex: string[];
  withdrawalsRootHex: string;
}

export interface MedVaultBatchArtifact {
  chainId: string;
  rollupId: string;
  batchIndex: number;
  prevStateRoot: string;
  stateRoot: string;
  withdrawalsRoot: string;
  txCount: number;
  epoch: string;
  ciphertextCommitment: string;
  plaintextCommitment: string;
  sealedBlobBase64: string;
  anchorSignBytesHex: string;
  anchorSignatureHex: string;
  pqcPublicKeyHex: string;
  withdrawals: GrantWithdrawal[];
  withdrawalProofs: SerializedWithdrawalProof[];
  createdAt: string;
}

export interface VerifyArtifactOptions {
  expectedSequencerPubKeyHex?: string;
  previousArtifact?: MedVaultBatchArtifact;
}

export interface BatchVerificationReport {
  valid: boolean;
  checks: {
    signatureValid: boolean;
    anchorSignBytesMatch: boolean;
    ciphertextCommitmentValid: boolean;
    withdrawalsRootMatch: boolean;
    allWithdrawalProofsValid: boolean;
    sealedHeaderValid: boolean;
    trustedSequencerValid: boolean;
    chainContinuityValid: boolean;
  };
  errors: string[];
}

export interface LedgerSnapshot {
  chainId: string;
  rollupId: string;
  batchIndex: number;
  prevStateRoot: string;
  balances: Record<string, string>;
  savedAt: string;
}
