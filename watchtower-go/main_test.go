package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadDemoArtifact(t *testing.T) MedVaultBatchArtifact {
	t.Helper()
	p := filepath.Join("..", "artifacts", "latest-batch.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("expected %s to exist (run `npm run demo` first): %v", p, err)
	}
	var artifact MedVaultBatchArtifact
	if err := json.Unmarshal(raw, &artifact); err != nil {
		t.Fatalf("failed to parse artifact JSON: %v", err)
	}
	return artifact
}

func TestVerifyValidTypeScriptArtifact(t *testing.T) {
	artifact := loadDemoArtifact(t)
	verdict := VerifyArtifactWithOptions(artifact, VerifyOptions{
		ExpectedSequencerPubKeyHex: artifact.PqcPublicKeyHex,
	})
	if verdict.Verdict != "VERIFIED" {
		t.Fatalf("expected VERIFIED, got %s with errors: %v", verdict.Verdict, verdict.Errors)
	}
	if !verdict.SealedHeaderOk || !verdict.Mldsa87Valid || !verdict.AnchorBytesValid || !verdict.CiphertextValid || !verdict.WithdrawalsValid || !verdict.TrustedSequencerValid || !verdict.ChainContinuityValid {
		t.Fatalf("expected all verification checks true, got %+v", verdict)
	}
}

func TestDetectsUntrustedSequencerKey(t *testing.T) {
	artifact := loadDemoArtifact(t)
	wrongKey := strings.Repeat("aa", 32)
	verdict := VerifyArtifactWithOptions(artifact, VerifyOptions{
		ExpectedSequencerPubKeyHex: wrongKey,
	})
	if verdict.Verdict != "FRAUD_ALERT" || verdict.TrustedSequencerValid {
		t.Fatalf("expected FRAUD_ALERT with TrustedSequencerValid=false, got %+v", verdict)
	}
}

func TestDetectsTamperedSignature(t *testing.T) {
	artifact := loadDemoArtifact(t)
	sig := []byte(artifact.AnchorSignatureHex)
	if sig[0] == 'a' {
		sig[0] = 'b'
	} else {
		sig[0] = 'a'
	}
	artifact.AnchorSignatureHex = string(sig)

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || verdict.Mldsa87Valid {
		t.Fatalf("expected FRAUD_ALERT with Mldsa87Valid=false, got %+v", verdict)
	}
}

func TestDetectsTamperedSealedBlob(t *testing.T) {
	artifact := loadDemoArtifact(t)
	blob, err := base64.StdEncoding.DecodeString(artifact.SealedBlobBase64)
	if err != nil {
		t.Fatalf("decode blob: %v", err)
	}
	blob[len(blob)-1] ^= 0xFF
	artifact.SealedBlobBase64 = base64.StdEncoding.EncodeToString(blob)

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || verdict.CiphertextValid {
		t.Fatalf("expected FRAUD_ALERT with CiphertextValid=false, got %+v", verdict)
	}
}

func TestDetectsTamperedWithdrawalAmount(t *testing.T) {
	artifact := loadDemoArtifact(t)
	if len(artifact.Withdrawals) == 0 {
		t.Skip("no withdrawals in artifact")
	}
	artifact.Withdrawals[0].Amount = "999999999"

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || verdict.WithdrawalsValid {
		t.Fatalf("expected FRAUD_ALERT with WithdrawalsValid=false, got %+v", verdict)
	}
}

func TestDetectsDuplicateAndMismatchedWithdrawalProofs(t *testing.T) {
	artifact := loadDemoArtifact(t)
	if len(artifact.Withdrawals) == 0 {
		t.Skip("no withdrawals in artifact")
	}
	w0 := artifact.Withdrawals[0]
	p0 := artifact.WithdrawalProofs[0]

	// Mismatched proof recipient must fail
	mismatched := artifact
	mismatched.WithdrawalProofs = []SerializedWithdrawalProof{p0}
	mismatched.WithdrawalProofs[0].Recipient = "qor1attacker000000000000000000000000000000"
	mv := VerifyArtifact(mismatched)
	if mv.Verdict != "FRAUD_ALERT" || mv.WithdrawalsValid {
		t.Fatalf("expected mismatched proof recipient to trigger FRAUD_ALERT, got %+v", mv)
	}

	// Duplicate proof index on a 2-withdrawal payload must fail
	dup := artifact
	dup.Withdrawals = []GrantWithdrawal{w0, w0}
	dup.WithdrawalProofs = []SerializedWithdrawalProof{p0, p0}
	dv := VerifyArtifact(dup)
	if dv.Verdict != "FRAUD_ALERT" || dv.WithdrawalsValid {
		t.Fatalf("expected duplicate proof index to trigger FRAUD_ALERT, got %+v", dv)
	}
}

func TestDetectsEpochMismatch(t *testing.T) {
	artifact := loadDemoArtifact(t)
	artifact.Epoch = "999"

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || verdict.SealedHeaderOk {
		t.Fatalf("expected FRAUD_ALERT with SealedHeaderOk=false, got %+v", verdict)
	}
}

func TestDetectsMissingWithdrawalProof(t *testing.T) {
	artifact := loadDemoArtifact(t)
	if len(artifact.WithdrawalProofs) == 0 {
		t.Skip("no withdrawal proofs in artifact")
	}
	artifact.WithdrawalProofs = artifact.WithdrawalProofs[:0]

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || verdict.WithdrawalsValid {
		t.Fatalf("expected FRAUD_ALERT with WithdrawalsValid=false, got %+v", verdict)
	}
}

func TestDetectsInvalidRollupID(t *testing.T) {
	artifact := loadDemoArtifact(t)
	artifact.RollupID = "INVALID/ID"

	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "FRAUD_ALERT" || len(verdict.Errors) == 0 {
		t.Fatalf("expected FRAUD_ALERT for invalid rollup ID, got %+v", verdict)
	}
}

func TestDetectsBrokenChainContinuity(t *testing.T) {
	prev := loadDemoArtifact(t)
	badNext := loadDemoArtifact(t)
	// Leaving BatchIndex=0 (expected 1) and mismatched PrevStateRoot must trigger continuity failure
	verdict := VerifyArtifactWithOptions(badNext, VerifyOptions{
		PreviousArtifact: &prev,
	})
	if verdict.Verdict != "FRAUD_ALERT" || verdict.ChainContinuityValid {
		t.Fatalf("expected FRAUD_ALERT with ChainContinuityValid=false, got %+v", verdict)
	}
}
