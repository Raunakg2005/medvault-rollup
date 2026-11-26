# MedVault Rollup

[![Built on QoreChain](https://build.qorechain.io/badge/medvault-rollup.svg)](https://build.qorechain.io/p/medvault-rollup)
[![CI](https://github.com/Raunakg2005/medvault-rollup/actions/workflows/ci.yml/badge.svg)](https://github.com/Raunakg2005/medvault-rollup/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-10b981)](https://raunakg2005.github.io/medvault-rollup/)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8.svg)](./LICENSE)

![MedVault Rollup](./assets/cover.png)

**Post-Quantum Clinical Trial & Medical Audit Rollup on QoreChain (`qorechain-diana`)**

- **Live Interactive Demo:** https://raunakg2005.github.io/medvault-rollup/
- **Testnet Operator (`qorechain-diana`, ML-DSA-87 Registered):** `qor1uqh0p0huusrl9jpcmkcgs3m46h3f0za7yr298p`
- **Category:** **Build Before Q-Day: The QoreChain Developer Fest** — **Protocol Builders**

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
|    • Collision-free JSON-array SHAKE-256 Merkle state roots binding          |
|      prevStateRoot, withdrawalsRoot, full checkpoints, and balances          |
|    • QoreChain v2 SHAKE-256 withdrawal trees + atomic ledger snapshots       |
|    • Signs AnchorSignBytesV2 with ML-DSA-87 (@qorechain/rdk + @qorechain/sdk)|
|                                                                              |
| 3. Hardened API & Idempotent L1 Settlement (src/server.ts, submit-batch.ts)  |
|    • Sliding-window rate limiting, Bearer auth, schema validation & /metrics |
|    • L1 batch reconciliation + atomic receipt persistence                    |
|                                                                              |
| 4. Independent Cross-Language Watchtower (watchtower-go/)                    |
|    • Written in Go using qorechain-rdk/packages/go, qorechain-pqc/go,        |
|      and qoreseal/go (zero shared runtime with TypeScript)                   |
|    • Verifies pinned sequencer pubkey, ML-DSA-87 signature, QoreSeal header, |
|      SHA3-256 commitment, duplicate-free v2 proofs & multi-batch continuity  |
+------------------------------------------------------------------------------+
```

---

## Protocol Builders Requirements Mapping

| Requirement | Implementation |
| :--- | :--- |
| **ML-DSA-87 Signed Batches** | `src/medvault/ledger.ts` (`anchorSignBytesV2` + `pqcSign` / `pqcVerify` + pinned sequencer pubkey) |
| **Deposits & L1 Withdrawals** | `src/medvault/ledger.ts` (`depositGrant`, `queueGrantWithdrawal`, `withdrawalsTree` v2 SHAKE-256 proofs bound into `stateRoot`) |
| **Verified Settlement Receipts** | `src/create.ts`, `src/submit-batch.ts` (L1 reconciliation + atomic receipts), `src/query-status.ts`, `verifyBatchArtifact()` |
| **Independent Watchtower** | `watchtower-go/` (`--verify-artifact`, `--verify-chain`, `--expected-pubkey`, `--cursor-file`, `--webhook`, `--watch`) |
| **ML-KEM-1024 Data Protection** | `src/medvault/vault.ts` (`@qorechain/qoreseal` hybrid envelopes & `EpochKeyManager` revocation) |
| **Zero-Hardcoding Config & API** | `src/config.ts`, `.env.example`, `src/server.ts` (rate limiting, Bearer token auth, Prometheus `/metrics`) |
| **Formal Threat Model** | [`THREAT_MODEL.md`](./THREAT_MODEL.md) |
| **AI-Native Documentation** | [`AI_USAGE.md`](./AI_USAGE.md) |

---

## Quickstart

### Prerequisites
- **Node.js >= 20**
- **Go >= 1.26.1** (see `watchtower-go/go.mod`)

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

### 4. Launch Hardened Web & Metrics Console
```bash
npm run web
# Health: http://127.0.0.1:3000/api/health
# Metrics: http://127.0.0.1:3000/metrics
```

### 5. Configuration & Zero-Hardcoding Environment Variables
Copy `.env.example` to `.env` to configure network, endpoints, key custody, pinned sequencer identity, timeouts, rate limits, and paths (`QORE_NETWORK`, `QORE_CHAIN_ID`, `QORE_ROLLUP_ID`, `QORE_REST_URL`, `MEDVAULT_EXPECTED_SEQUENCER_PUBKEY_HEX`, `MEDVAULT_API_TOKEN`, `MEDVAULT_RATE_LIMIT_MAX`, `MEDVAULT_ALERT_WEBHOOK_URL`, `MEDVAULT_CURSOR_PATH`).

---

## Credits & Open-Source Kits Used
- **QoreChain Rollup Development Kit**: `@qorechain/rdk` & `github.com/qorechain/qorechain-rdk/packages/go`
- **QoreChain SDK, EVM & PQC**: `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/pqc` & `github.com/qorechain/qorechain-pqc/go`
- **QoreSeal**: `@qorechain/qoreseal` & `github.com/qorechain/qoreseal/go`
- **QoreScan**: `@qorechain/qorescan` (CycloneDX 1.6 CBOM + DORA compliance reporting)
- **Scaffold**: `create-qorechain-rollup` (`enterprise-rollup` preset)

---

## License
Published under the [MIT License](./LICENSE).
