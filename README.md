# MedVault Rollup

**Post-Quantum Clinical Trial & Medical Audit Rollup on QoreChain (`qorechain-diana`)**

Built for **Build Before Q-Day: The QoreChain Developer Fest** — **Protocol Builders** category.

Clinical trial checkpoints, diagnostic results, and patient cohort audits must remain confidential for **50+ years**. That makes healthcare the #1 real-world target of **Harvest Now, Decrypt Later (HNDL)** quantum adversaries: data posted or encrypted on classical curves today can be archived and decrypted once quantum computers break RSA/ECDSA.

**MedVault Rollup** solves both confidentiality and settlement integrity with a dual-client (**TypeScript + Go**) post-quantum rollup architecture on QoreChain.

---

## Architecture

```text
+------------------------------------------------------------------------------+
|                        MedVault Rollup (TypeScript + Go)                     |
+------------------------------------------------------------------------------+
| 1. Sealed Clinical Inbox (src/medvault/vault.ts)                             |
|    • ML-KEM-1024 + X25519 hybrid envelopes via @qorechain/qoreseal           |
|    • EpochKeyManager rotates keys automatically when a site is revoked       |
|                                                                              |
| 2. Deterministic L2 Ledger & Sequencer (src/medvault/ledger.ts)              |
|    • Computes SHAKE-256 binary Merkle state roots                            |
|    • Builds QoreChain v2 SHAKE-256 withdrawal trees + inclusion proofs       |
|    • Signs AnchorSignBytesV2 with ML-DSA-87 (@qorechain/rdk + @qorechain/sdk)|
|                                                                              |
| 3. QoreChain Testnet Settlement (qorechain-diana)                            |
|    • create-qorechain-rollup enterprise profile + RDK settlement batches     |
|    • Milestone-gated research grant withdrawals to L1                        |
|                                                                              |
| 4. Independent Cross-Language Watchtower (watchtower-go/)                    |
|    • Written in Go using qorechain-rdk/packages/go, qorechain-pqc/go,        |
|      and qoreseal/go                                                         |
|    • Independently verifies ML-DSA-87 signatures, QoreSeal headers,          |
|      SHA3-256 ciphertext commitments, and v2 withdrawal Merkle proofs        |
+------------------------------------------------------------------------------+
```

---

## Protocol Builders Requirements Mapping

| Requirement | Implementation |
| :--- | :--- |
| **ML-DSA-87 Signed Batches** | `src/medvault/ledger.ts` (`anchorSignBytesV2` + `pqcSign` / `pqcVerify`) |
| **Deposits & L1 Withdrawals** | `src/medvault/ledger.ts` (`depositGrant`, `queueGrantWithdrawal`, `withdrawalsTree` v2 SHAKE-256 proofs) |
| **Verified Settlement Receipts** | `src/create.ts`, `src/submit-batch.ts`, `src/query-status.ts`, `verifyBatchArtifact()` |
| **Independent Watchtower** | `watchtower-go/main.go` (Go binary verifying TypeScript artifacts & polling QoreChain REST API) |
| **ML-KEM-1024 Data Protection** | `src/medvault/vault.ts` (`@qorechain/qoreseal` hybrid envelopes & `EpochKeyManager` revocation) |
| **Formal Threat Model** | [`THREAT_MODEL.md`](./THREAT_MODEL.md) |
| **AI-Native Documentation** | [`AI_USAGE.md`](./AI_USAGE.md) |

---

## Quickstart

### Prerequisites
- **Node.js ≥ 20**
- **Go ≥ 1.25**

### 1. Install & Run TypeScript Checks + Unit Tests
```bash
npm install
npm run typecheck
npm test
```

### 2. Run End-to-End Post-Quantum Demo (Generates `artifacts/latest-batch.json` & Queries Live Testnet)
```bash
npm run demo
```

### 3. Run Independent Go Watchtower Verification & Live Testnet Monitor
```bash
cd watchtower-go
go test -v ./...
go run . --verify-artifact ../artifacts/latest-batch.json
go run . --watch --rollup medvault-rollup --rest https://api-testnet.qore.host
```

### 4. Launch Interactive Web Console
```bash
npm run web
# Open http://localhost:3000
```

### 5. Live Rollup Deployment on QoreChain Testnet (`qorechain-diana`)
```bash
cp .env.example .env
# Add your funded QORE_MNEMONIC in .env
npm run doctor
npm run create
npm run submit-batch
npm run query-status
```

---

## Credits & Open-Source Kits Used
- **QoreChain Rollup Development Kit**: `@qorechain/rdk` & `github.com/qorechain/qorechain-rdk/packages/go`
- **QoreChain SDK & PQC**: `@qorechain/sdk`, `@qorechain/pqc` & `github.com/qorechain/qorechain-pqc/go`
- **QoreSeal**: `@qorechain/qoreseal` & `github.com/qorechain/qoreseal/go`
- **QoreScan**: `@qorechain/qorescan` (CycloneDX CBOM inventory)
- **Scaffold**: `create-qorechain-rollup` (`enterprise-rollup` preset)

---

## License
Published under the [MIT License](./LICENSE).
