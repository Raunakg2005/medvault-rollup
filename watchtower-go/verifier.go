package main

import (
	"crypto/sha3"
	"crypto/subtle"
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

type VerifyOptions struct {
	ExpectedSequencerPubKeyHex string
	PreviousArtifact           *MedVaultBatchArtifact
}

type AuditVerdict struct {
	Verdict               string   `json:"verdict"`
	ChainID               string   `json:"chainId"`
	RollupID              string   `json:"rollupId"`
	BatchIndex            uint64   `json:"batchIndex"`
	BatchHeaderEpoch      uint64   `json:"batchHeaderEpoch"`
	BatchContext          string   `json:"batchContext"`
	SealedHeaderOk        bool     `json:"sealedHeaderValid"`
	Mldsa87Valid          bool     `json:"mldsa87Valid"`
	AnchorBytesValid      bool     `json:"anchorBytesValid"`
	CiphertextValid       bool     `json:"ciphertextCommitmentValid"`
	WithdrawalsValid      bool     `json:"withdrawalsTreeValid"`
	TrustedSequencerValid bool     `json:"trustedSequencerValid"`
	ChainContinuityValid  bool     `json:"chainContinuityValid"`
	Errors                []string `json:"errors"`
}

func equalHexConstantTime(a, b string) bool {
	na := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "0x"))
	nb := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(b), "0x"))
	if len(na) == 0 || len(na) != len(nb) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(na), []byte(nb)) == 1
}

// VerifyArtifact validates a TypeScript-generated MedVaultBatchArtifact without
// pinned sequencer identity or parent batch linkage.
func VerifyArtifact(artifact MedVaultBatchArtifact) AuditVerdict {
	return VerifyArtifactWithOptions(artifact, VerifyOptions{})
}

// VerifyArtifactWithOptions independently validates a MedVaultBatchArtifact:
// pinned sequencer key, 32-byte roots, txCount bounds, QoreSeal header,
// SHA3-256 ciphertext commitment, AnchorSignBytesV2, ML-DSA-87 signature,
// duplicate-free v2 SHAKE-256 withdrawal Merkle proofs, and parent continuity.
func VerifyArtifactWithOptions(artifact MedVaultBatchArtifact, opts VerifyOptions) AuditVerdict {
	verdict := AuditVerdict{
		Verdict:               "FRAUD_ALERT",
		ChainID:               artifact.ChainID,
		RollupID:              artifact.RollupID,
		BatchIndex:            artifact.BatchIndex,
		TrustedSequencerValid: true,
		ChainContinuityValid:  true,
		Errors:                []string{},
	}

	if strings.TrimSpace(artifact.ChainID) == "" {
		verdict.Errors = append(verdict.Errors, "chainId must be non-empty")
	}
	if !rdk.IsValidRollupID(artifact.RollupID) {
		verdict.Errors = append(verdict.Errors, fmt.Sprintf("invalid rollupId %q", artifact.RollupID))
	}
	if artifact.TxCount == 0 || artifact.TxCount < uint64(len(artifact.Withdrawals)) {
		verdict.Errors = append(verdict.Errors, "txCount must be > 0 and >= len(withdrawals)")
	}

	if strings.TrimSpace(opts.ExpectedSequencerPubKeyHex) != "" {
		if !equalHexConstantTime(artifact.PqcPublicKeyHex, opts.ExpectedSequencerPubKeyHex) {
			verdict.TrustedSequencerValid = false
			verdict.Errors = append(verdict.Errors, "sequencer public key does not match pinned trusted key")
		}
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
		if equalHexConstantTime(actualCommit, artifact.CiphertextCommitment) {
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
	if equalHexConstantTime(expectedAnchorHex, artifact.AnchorSignBytesHex) {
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

	// 4. Recompute v2 SHAKE-256 withdrawals Merkle tree & verify all duplicate-free withdrawal proofs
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
				if !equalHexConstantTime(expectedWRoot, artifact.WithdrawalsRoot) {
					verdict.WithdrawalsValid = false
					verdict.Errors = append(verdict.Errors, "withdrawalsRoot mismatch")
				}
				hashLeavesFalse := false
				merkleOpts := &rdk.MerkleOptions{HashLeaves: &hashLeavesFalse}
				seenIndices := make(map[int]bool, len(artifact.WithdrawalProofs))
				for _, p := range artifact.WithdrawalProofs {
					if p.WithdrawalIndex < 0 || p.WithdrawalIndex >= len(tree.Leaves) {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, "withdrawal proof index out of range")
						continue
					}
					if seenIndices[p.WithdrawalIndex] {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, fmt.Sprintf("duplicate withdrawal proof index #%d", p.WithdrawalIndex))
						continue
					}
					seenIndices[p.WithdrawalIndex] = true

					wEntry := artifact.Withdrawals[p.WithdrawalIndex]
					if p.Recipient != wEntry.Recipient || p.Denom != wEntry.Denom || p.Amount != wEntry.Amount {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, fmt.Sprintf("withdrawal proof #%d does not match withdrawal entry", p.WithdrawalIndex))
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
					if !siblingErr && !rdk.VerifyBinaryMerkleProof(tree.Leaves[p.WithdrawalIndex], p.WithdrawalIndex, siblings, tree.Root, merkleOpts) {
						verdict.WithdrawalsValid = false
						verdict.Errors = append(verdict.Errors, fmt.Sprintf("withdrawal proof #%d failed", p.WithdrawalIndex))
					}
				}
			}
		}
	}

	// 5. Optional parent-batch chain continuity check
	if opts.PreviousArtifact != nil {
		prev := opts.PreviousArtifact
		if artifact.ChainID != prev.ChainID {
			verdict.ChainContinuityValid = false
			verdict.Errors = append(verdict.Errors, "chain continuity broken: chainId mismatch")
		}
		if artifact.RollupID != prev.RollupID {
			verdict.ChainContinuityValid = false
			verdict.Errors = append(verdict.Errors, "chain continuity broken: rollupId mismatch")
		}
		if artifact.BatchIndex != prev.BatchIndex+1 {
			verdict.ChainContinuityValid = false
			verdict.Errors = append(verdict.Errors, fmt.Sprintf("chain continuity broken: expected batchIndex %d, got %d", prev.BatchIndex+1, artifact.BatchIndex))
		}
		if !equalHexConstantTime(artifact.PrevStateRoot, prev.StateRoot) {
			verdict.ChainContinuityValid = false
			verdict.Errors = append(verdict.Errors, "chain continuity broken: prevStateRoot does not match previous stateRoot")
		}
		curEp, curErr := strconv.ParseUint(artifact.Epoch, 10, 64)
		prevEp, prevErr := strconv.ParseUint(prev.Epoch, 10, 64)
		if curErr != nil || prevErr != nil || curEp < prevEp {
			verdict.ChainContinuityValid = false
			verdict.Errors = append(verdict.Errors, "chain continuity broken: QoreSeal epoch rolled backwards")
		}
	}

	if verdict.SealedHeaderOk &&
		verdict.Mldsa87Valid &&
		verdict.AnchorBytesValid &&
		verdict.CiphertextValid &&
		verdict.WithdrawalsValid &&
		verdict.TrustedSequencerValid &&
		verdict.ChainContinuityValid &&
		len(verdict.Errors) == 0 {
		verdict.Verdict = "VERIFIED"
	}
	return verdict
}
