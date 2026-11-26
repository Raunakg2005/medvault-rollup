package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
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
	verdict := VerifyArtifact(artifact)
	if verdict.Verdict != "VERIFIED" {
		t.Fatalf("expected VERIFIED, got %s with errors: %v", verdict.Verdict, verdict.Errors)
	}
	if !verdict.SealedHeaderOk || !verdict.Mldsa87Valid || !verdict.AnchorBytesValid || !verdict.CiphertextValid || !verdict.WithdrawalsValid {
		t.Fatalf("expected all verification checks true, got %+v", verdict)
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
