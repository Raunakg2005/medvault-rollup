package main

import (
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	pqc "github.com/qorechain/qorechain-pqc/go"
	rdk "github.com/qorechain/qorechain-rdk/packages/go"
	qoreseal "github.com/qorechain/qoreseal/go"
)

type GrantWithdrawal struct {
	Recipient    string `json:"recipient"`
	Denom        string `json:"denom"`
	Amount       string `json:"amount"`
	MilestoneRef string `json:"milestoneRef"`
}

type SerializedWithdrawalProof struct {
	WithdrawalIndex    int      `json:"withdrawalIndex"`
	Recipient          string   `json:"recipient"`
	Denom              string   `json:"denom"`
	Amount             string   `json:"amount"`
	LeafHex            string   `json:"leafHex"`
	SiblingsHex        []string `json:"siblingsHex"`
	WithdrawalsRootHex string   `json:"withdrawalsRootHex"`
}

type MedVaultBatchArtifact struct {
	ChainID              string                      `json:"chainId"`
	RollupID             string                      `json:"rollupId"`
	BatchIndex           uint64                      `json:"batchIndex"`
	PrevStateRoot        string                      `json:"prevStateRoot"`
	StateRoot            string                      `json:"stateRoot"`
	WithdrawalsRoot      string                      `json:"withdrawalsRoot"`
	TxCount              uint64                      `json:"txCount"`
	Epoch                string                      `json:"epoch"`
	CiphertextCommitment string                      `json:"ciphertextCommitment"`
	PlaintextCommitment  string                      `json:"plaintextCommitment"`
	SealedBlobBase64     string                      `json:"sealedBlobBase64"`
	AnchorSignBytesHex   string                      `json:"anchorSignBytesHex"`
	AnchorSignatureHex   string                      `json:"anchorSignatureHex"`
	PqcPublicKeyHex      string                      `json:"pqcPublicKeyHex"`
	Withdrawals          []GrantWithdrawal           `json:"withdrawals"`
	WithdrawalProofs     []SerializedWithdrawalProof `json:"withdrawalProofs"`
	CreatedAt            string                      `json:"createdAt"`
}

type AuditVerdict struct {
	Verdict          string   `json:"verdict"`
	ChainID          string   `json:"chainId"`
	RollupID         string   `json:"rollupId"`
	BatchIndex       uint64   `json:"batchIndex"`
	BatchHeaderEpoch uint64   `json:"batchHeaderEpoch"`
	BatchContext     string   `json:"batchContext"`
	SealedHeaderOk   bool     `json:"sealedHeaderValid"`
	Mldsa87Valid     bool     `json:"mldsa87Valid"`
	AnchorBytesValid bool     `json:"anchorBytesValid"`
	CiphertextValid  bool     `json:"ciphertextCommitmentValid"`
	WithdrawalsValid bool     `json:"withdrawalsTreeValid"`
	Errors           []string `json:"errors"`
}

// VerifyArtifact independently validates a TypeScript-generated MedVaultBatchArtifact:
// rollup ID, 32-byte roots, QoreSeal batch header, SHA3-256 ciphertext commitment,
// AnchorSignBytesV2, ML-DSA-87 signature, and v2 SHAKE-256 withdrawal Merkle proofs.
func VerifyArtifact(artifact MedVaultBatchArtifact) AuditVerdict {
	verdict := AuditVerdict{
		Verdict:    "FRAUD_ALERT",
		ChainID:    artifact.ChainID,
		RollupID:   artifact.RollupID,
		BatchIndex: artifact.BatchIndex,
		Errors:     []string{},
	}

	if strings.TrimSpace(artifact.ChainID) == "" {
		verdict.Errors = append(verdict.Errors, "chainId must be non-empty")
	}
	if !rdk.IsValidRollupID(artifact.RollupID) {
		verdict.Errors = append(verdict.Errors, fmt.Sprintf("invalid rollupId %q", artifact.RollupID))
	}

	// 1. Validate 32-byte roots
	if prevBytes, err := rdk.HexToBytes(artifact.PrevStateRoot); err != nil || len(prevBytes) != 32 {
		verdict.Errors = append(verdict.Errors, "prevStateRoot must be 32 bytes")
	}
	if stateRootBytes, err := rdk.HexToBytes(artifact.StateRoot); err != nil || len(stateRootBytes) != 32 {
		verdict.Errors = append(verdict.Errors, "stateRoot must be 32 bytes")
	}
	if wRootBytes, err := rdk.HexToBytes(artifact.WithdrawalsRoot); err != nil || len(wRootBytes) != 32 {
		verdict.Errors = append(verdict.Errors, "withdrawalsRoot must be 32 bytes")
	}

	// 2. Decode QoreSeal batch blob, parse header, check epoch/context/index, and verify SHA3-256
	blob, err := base64.StdEncoding.DecodeString(artifact.SealedBlobBase64)
	if err != nil || len(blob) == 0 {
		verdict.Errors = append(verdict.Errors, "invalid base64 sealedBlobBase64")
	} else {
		hdr, herr := qoreseal.ParseBatchHeader(blob)
		if herr != nil {
			verdict.Errors = append(verdict.Errors, fmt.Sprintf("invalid QoreSeal batch header: %v", herr))
		} else {
			verdict.BatchHeaderEpoch = hdr.Epoch
			verdict.BatchContext = hdr.Context
			headerOk := true
			if hdr.Context != artifact.RollupID {
				headerOk = false
				verdict.Errors = append(verdict.Errors, "QoreSeal batch context does not match rollupId")
			}
			if hdr.BatchIndex != artifact.BatchIndex {
				headerOk = false
				verdict.Errors = append(verdict.Errors, "QoreSeal batchIndex mismatch")
			}
			declaredEpoch, epErr := strconv.ParseUint(artifact.Epoch, 10, 64)
			if epErr != nil || hdr.Epoch != declaredEpoch {
				headerOk = false
				verdict.Errors = append(verdict.Errors, "QoreSeal batch epoch mismatch")
			}
			verdict.SealedHeaderOk = headerOk
		}

		sum := sha3.Sum256(blob)
		actualCommit := hex.EncodeToString(sum[:])
		if strings.EqualFold(actualCommit, strings.TrimPrefix(artifact.CiphertextCommitment, "0x")) {
			verdict.CiphertextValid = true
		} else {
			verdict.Errors = append(verdict.Errors, "SHA3-256 ciphertextCommitment mismatch against sealed blob")
		}
	}

	// 3. Recompute canonical AnchorSignBytesV2 and verify ML-DSA-87 signature
	expectedAnchorBytes := rdk.AnchorSignBytesV2(
		artifact.ChainID,
		artifact.RollupID,
		artifact.BatchIndex,
		artifact.StateRoot,
		artifact.CiphertextCommitment,
		artifact.TxCount,
		"",
	)
	expectedAnchorHex := hex.EncodeToString(expectedAnchorBytes)
	if strings.EqualFold(expectedAnchorHex, artifact.AnchorSignBytesHex) {
		verdict.AnchorBytesValid = true
	} else {
		verdict.Errors = append(verdict.Errors, "AnchorSignBytesV2 mismatch")
	}

	pubKey, pubErr := hex.DecodeString(strings.TrimPrefix(artifact.PqcPublicKeyHex, "0x"))
	sig, sigErr := hex.DecodeString(strings.TrimPrefix(artifact.AnchorSignatureHex, "0x"))
	if pubErr != nil || sigErr != nil {
		verdict.Errors = append(verdict.Errors, "invalid hex public key or signature")
	} else if pqc.MLDSA87.Verify(pubKey, expectedAnchorBytes, sig) {
		verdict.Mldsa87Valid = true
	} else {
		verdict.Errors = append(verdict.Errors, "ML-DSA-87 signature verification failed")
	}

	// 4. Recompute v2 SHAKE-256 withdrawals Merkle tree & verify all withdrawal proofs
	verdict.WithdrawalsValid = true
	if len(artifact.WithdrawalProofs) != len(artifact.Withdrawals) {
		verdict.WithdrawalsValid = false
		verdict.Errors = append(verdict.Errors, "withdrawalProofs count does not match withdrawals count")
	}

	if verdict.WithdrawalsValid && len(artifact.Withdrawals) > 0 {
		wInputs := make([]rdk.Withdrawal, 0, len(artifact.Withdrawals))
		for _, w := range artifact.Withdrawals {
			amt, parseErr := strconv.ParseUint(w.Amount, 10, 64)
			if parseErr != nil {
				verdict.WithdrawalsValid = false
				verdict.Errors = append(verdict.Errors, fmt.Sprintf("invalid withdrawal amount %q", w.Amount))
				break
			}
			wInputs = append(wInputs, rdk.Withdrawal{
				Recipient: w.Recipient,
				Denom:     w.Denom,
				Amount:    amt,
			})
		}
		if verdict.WithdrawalsValid {
			tree, terr := rdk.NewWithdrawalsTree(wInputs, rdk.WithdrawalsTreeOptions{
				RollupID: artifact.RollupID,
				Version:  "v2",
				ChainID:  artifact.ChainID,
			})
			if terr != nil {
				verdict.WithdrawalsValid = false
				verdict.Errors = append(verdict.Errors, fmt.Sprintf("withdrawals tree error: %v", terr))
			} else {
				expectedWRoot := "0x" + hex.EncodeToString(tree.Root)
				if !strings.EqualFold(expectedWRoot, artifact.WithdrawalsRoot) {
					verdict.WithdrawalsValid = false
					verdict.Errors = append(verdict.Errors, "withdrawalsRoot mismatch")
				}
				hashLeavesFalse := false
				opts := &rdk.MerkleOptions{HashLeaves: &hashLeavesFalse}
				for _, p := range artifact.WithdrawalProofs {
					if p.WithdrawalIndex < 0 || p.WithdrawalIndex >= len(tree.Leaves) {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, "withdrawal proof index out of range")
						continue
					}
					siblings := make([][]byte, 0, len(p.SiblingsHex))
					siblingErr := false
					for _, sh := range p.SiblingsHex {
						sb, decErr := hex.DecodeString(strings.TrimPrefix(sh, "0x"))
						if decErr != nil {
							siblingErr = true
							verdict.WithdrawalsValid = false
							verdict.Errors = append(verdict.Errors, fmt.Sprintf("invalid sibling hex in proof #%d: %v", p.WithdrawalIndex, decErr))
							break
						}
						siblings = append(siblings, sb)
					}
					if !siblingErr && !rdk.VerifyBinaryMerkleProof(tree.Leaves[p.WithdrawalIndex], p.WithdrawalIndex, siblings, tree.Root, opts) {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, fmt.Sprintf("withdrawal proof #%d failed", p.WithdrawalIndex))
					}
				}
			}
		}
	}

	if verdict.SealedHeaderOk && verdict.Mldsa87Valid && verdict.AnchorBytesValid && verdict.CiphertextValid && verdict.WithdrawalsValid && len(verdict.Errors) == 0 {
		verdict.Verdict = "VERIFIED"
	}
	return verdict
}
