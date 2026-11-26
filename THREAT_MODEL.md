# MedVault Rollup — Formal Threat Model

## 1. System Scope & Assets
MedVault Rollup protects two primary classes of assets on `qorechain-diana` (QoreChain Testnet):
1. **Confidential Clinical Payloads:** Phase I–III clinical trial checkpoints, biomarker summaries, and patient cohort hashes sealed inside `@qorechain/qoreseal` envelopes.
2. **Research Grant Escrow & L1 Withdrawals:** Sponsor-funded `uqor` balances in the rollup ledger released to trial sites upon verified milestone batches.

---

## 2. Adversary Model
We evaluate MedVault against four realistic adversaries:
- **A1 (HNDL Quantum Adversary):** Harvests all public DA blobs and L1 transactions today and uses a CRQC (Cryptographically Relevant Quantum Computer) in 10–30 years to break classical ECDH/ECDSA.
- **A2 (Q-Day Classical Key Recovery):** Recovers a sequencer or user's classical `secp256k1` private key via Shor's algorithm.
- **A3 (Malicious / Compromised Sequencer):** Attempts to tamper with `stateRoot`, forge `withdrawalsRoot`, backdate trial results, or publish corrupted DA commitments.
- **A4 (Revoked Trial Site):** A previously authorized clinic whose access is terminated mid-trial attempts to decrypt future clinical batches.

---

## 3. Threat Analysis & Mitigations

### T1: Harvest Now, Decrypt Later (Adversary A1)
- **Attack:** Adversary captures QoreChain posted DA blobs (`sealedBlobBase64`) and stores them until CRQCs break X25519/secp256k1.
- **Mitigation:** `MedVaultConfidentialStore` seals individual checkpoints with **hybrid ML-KEM-1024 + X25519** (`@qorechain/qoreseal`, FIPS-203) and seals batch blobs with AES-256-GCM epoch keys distributed under ML-KEM-1024. The combined HKDF key derivation (`SHA3-256("qorechain-qoreseal-hybrid-v1" || ssMlkem || ssX25519 || ...)`) requires breaking **both** X25519 and ML-KEM-1024.

### T2: Classical Key Compromise / Q-Day Signature Forgery (Adversary A2)
- **Attack:** Adversary recovers the operator's `secp256k1` private key and tries to submit a fake settlement batch or drain L1 grant funds.
- **Mitigation:**
  1. All native QoreChain transactions in `src/signer.ts` use hybrid **secp256k1 + ML-DSA-87** signing (`connectOperator`).
  2. Every batch anchor binds `AnchorSignBytesV2` (`chainId`, `layerId`, `batchIndex`, `stateRoot`, `ciphertextCommitment`, `txCount`) with an **ML-DSA-87** signature (`pqcSign`).
  3. Cross-chain replay is prevented because `chainId` (`qorechain-diana`) is domain-separated inside both `AnchorSignBytesV2` and `withdrawalLeafV2`.

### T3: Sequencer Tampering or Single-Client Bug (Adversary A3)
- **Attack:** Sequencer alters a withdrawal amount, swaps `stateRoot`, or alters the DA blob without updating commitments, or a bug in the TypeScript client hides a verification flaw.
- **Mitigation:**
  - **Independent Cross-Language Go Watchtower (`watchtower-go/`):** Compiled against `qorechain-pqc/go`, `qorechain-rdk/packages/go`, and `qoreseal/go`. It independently recomputes:
    1. `SHA3-256(sealedBlob)` vs `ciphertextCommitment`
    2. `qoreseal.ParseBatchHeader(blob)` context & batch index
    3. `rdk.AnchorSignBytesV2(...)` byte-for-byte match
    4. `pqc.MLDSA87.Verify(...)` strict-size signature verification
    5. `rdk.NewWithdrawalsTree(..., Version: "v2")` + `rdk.VerifyBinaryMerkleProof`
  - Any mismatch immediately triggers `FRAUD_ALERT` with a non-zero exit code.

### T4: Revoked Site Reading Post-Revocation Data (Adversary A4)
- **Attack:** A site removed from the clinical consortium attempts to decrypt new batch blobs using its previous epoch key.
- **Mitigation:** `revokeMember()` invokes `EpochKeyManager.removeMember()`, which increments the epoch (`epoch -> epoch + 1`), generates a fresh 256-bit symmetric key, and distributes it only to remaining active members' ML-KEM-1024 keys. Tested directly in `test/medvault.test.ts` and `demo-flow.ts`.

### T5: Withdrawal Merkle Proof Forgery / Double-Claiming
- **Attack:** Attacker submits an inflated `amount` or wrong `recipient` against a settled `withdrawalsRoot`.
- **Mitigation:** Each withdrawal leaf is hashed with QoreChain's v2 domain-separated SHAKE-256 format (`withdrawalLeafV2`), binding `chainId`, `rollupId`, `withdrawalIndex`, `recipient`, `denom`, and `amount`. Tampering with any field invalidates the sibling Merkle path in both TypeScript (`verifyBatchArtifact`) and Go (`VerifyArtifact`).

---

## 4. Residual Risks & Operational Controls
- **Seed Custody:** Epoch keys and ML-DSA-87 / ML-KEM-1024 seeds (`QORE_MNEMONIC`, `QORE_PQC_SEED_HEX`) must be kept in HSM/secrets management in production and never committed to git (enforced via `.gitignore`).
- **Sequencer Liveness:** If the primary sequencer goes offline or censors checkpoints, users can monitor `latestHeight` and `latestBatch` via `watchtower-go --watch` and trigger governance/pause actions.
