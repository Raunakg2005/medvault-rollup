# MedVault Rollup — Formal Threat Model

## 1. System Scope & Assets
MedVault Rollup protects two primary classes of assets on `qorechain-diana` (QoreChain Testnet):
1. **Confidential Clinical Payloads:** Phase I–III clinical trial checkpoints, biomarker summaries, and patient cohort hashes sealed inside `@qorechain/qoreseal` envelopes.
2. **Research Grant Escrow & L1 Withdrawals:** Sponsor-funded `uqor` balances in the rollup ledger released to trial sites upon verified milestone batches.

---

## 2. Adversary Model
We evaluate MedVault against five realistic adversaries:
- **A1 (HNDL Quantum Adversary):** Harvests all public DA blobs and L1 transactions today and uses a CRQC (Cryptographically Relevant Quantum Computer) in 10–30 years to break classical ECDH/ECDSA.
- **A2 (Q-Day Classical Key Recovery):** Recovers a sequencer or user's classical `secp256k1` private key via Shor's algorithm.
- **A3 (Malicious / Compromised Sequencer):** Attempts to substitute an untrusted signing key, tamper with `stateRoot`, forge `withdrawalsRoot`, skip/duplicate withdrawal proofs, or publish corrupted DA commitments.
- **A4 (Revoked Trial Site):** A previously authorized clinic whose access is terminated mid-trial attempts to decrypt future clinical batches.
- **A5 (API / Network DoS & Payload Manipulation):** Floods HTTP verification endpoints, sends malformed artifacts or oversized payloads, or replays already-settled L1 batches.

---

## 3. Threat Analysis & Mitigations

### T1: Harvest Now, Decrypt Later (Adversary A1)
- **Attack:** Adversary captures QoreChain posted DA blobs (`sealedBlobBase64`) and stores them until CRQCs break X25519/secp256k1.
- **Mitigation:** `MedVaultConfidentialStore` seals individual checkpoints with **hybrid ML-KEM-1024 + X25519** (`@qorechain/qoreseal`, FIPS-203) and seals batch blobs with AES-256-GCM epoch keys distributed under ML-KEM-1024. Breaking ciphertext confidentiality requires breaking **both** X25519 and ML-KEM-1024.

### T2: Classical Key Compromise / Q-Day Signature Forgery (Adversary A2)
- **Attack:** Adversary recovers the operator's `secp256k1` private key and tries to submit a fake settlement batch or drain L1 grant funds.
- **Mitigation:**
  1. All native QoreChain transactions in `src/signer.ts` use hybrid **secp256k1 + ML-DSA-87** signing (`connectOperator`).
  2. Every batch anchor binds `AnchorSignBytesV2` (`chainId`, `layerId`, `batchIndex`, `stateRoot`, `ciphertextCommitment`, `txCount`) with an **ML-DSA-87** signature (`pqcSign`).
  3. Because `computeStateRoot()` cryptographically binds `prevStateRoot`, `withdrawalsRoot`, canonical JSON-array checkpoints (preventing delimiter injection), and sorted grant balances, the ML-DSA-87 anchor signature covers withdrawals as well as state transitions.

### T3: Rogue Sequencer Key, Proof Duplication & Chain Forking (Adversary A3)
- **Attack:** Attacker signs a tampered artifact with a rogue ML-DSA-87 keypair (`pqcPublicKeyHex`), duplicates proof `#0` to bypass withdrawal `#1`, or forks parent `prevStateRoot` / batch sequence.
- **Mitigation:**
  - **Pinned Sequencer Trust Anchor:** Both TypeScript (`verifyBatchArtifact`) and Go (`VerifyArtifactWithOptions` / `--expected-pubkey`) support constant-time verification against `MEDVAULT_EXPECTED_SEQUENCER_PUBKEY_HEX`, rejecting self-asserted rogue keys.
  - **Strict Proof Accountability:** Both verifiers reject duplicate `withdrawalIndex` values, out-of-range indices, and proof-to-withdrawal field mismatches (`recipient`, `denom`, `amount`).
  - **Chain Continuity Verification:** `verifyBatchArtifact(..., { previousArtifact })` and Go `watchtower-go --verify-chain` enforce `batchIndex == prev.batchIndex + 1`, `prevStateRoot == prev.stateRoot`, matching chain/rollup IDs, and monotonic QoreSeal epochs.

### T4: Revoked Site Reading Post-Revocation Data (Adversary A4)
- **Attack:** A site removed from the clinical consortium attempts to decrypt new batch blobs using its previous epoch key.
- **Mitigation:** `revokeMember()` invokes `EpochKeyManager.removeMember()`, which increments the epoch (`epoch -> epoch + 1`), generates a fresh 256-bit symmetric key, and distributes it only to remaining active members' ML-KEM-1024 keys.

### T5: HTTP DoS, Malformed Input, Double Submission & Restart Loss (Adversary A5)
- **Attack:** Resource exhaustion via PQC verification floods, schema-invalid requests, duplicate L1 batch submission, or state loss on process crash.
- **Mitigation:**
  - `src/server.ts` enforces per-IP sliding-window rate limiting (`429`), optional constant-time Bearer token auth (`401`), runtime artifact schema validation (`400`), `maxBodyBytes` guards (`413`), HTTP timeouts, and Prometheus `/metrics`.
  - `src/medvault/ledger.ts` supports atomic `.tmp`-and-rename `LedgerSnapshot` persistence; `src/submit-batch.ts` reconciles L1 `latestBatch` before submitting and writes atomic receipts.

---

## 4. Residual Risks & Operational Controls
- **Seed & Token Custody:** Keep `QORE_MNEMONIC`, `QORE_PQC_SEED_HEX`, and `MEDVAULT_API_TOKEN` in HSM/secrets management in production and never commit `.env` (enforced via `.gitignore`).
- **Sequencer Liveness & Fraud Alerting:** `watchtower-go --watch` and `--webhook` enable continuous L1 polling, atomic cursor tracking, and automated fraud alert webhooks.
