# AI Usage Documentation (`AI_USAGE.md`)

This file documents how AI tools were used to design, implement, and verify **MedVault Rollup** for the **Best AI-Native Build** special award.

---

## 1. AI Workflow & Tooling
- **Coding Agent:** Antigravity / Gemini agentic IDE workflow.
- **Role Split (Human vs. AI):**
  - **Human Direction & Domain Design:** Selected the clinical trial & medical audit domain (targeting 50-year HNDL confidentiality), chose the dual-client **TypeScript + Go** architecture for Protocol Builders client diversity, reviewed QoreChain testnet requirements (`build.qorechain.io`), and directed verification checks.
  - **AI Execution & Verification Loop:** Inspected installed QoreChain `.d.ts` type definitions (`@qorechain/rdk`, `@qorechain/qoreseal`, `@qorechain/sdk`) and Go package documentation (`go doc`), scaffolded the `enterprise-rollup` template, authored the modular TS sequencer/vault + Go watchtower, and wrote cross-language adversarial tests.

---

## 2. Iterative Engineering & Verification Loop
1. **API Grounding Before Code Generation:**
   - Inspected `node_modules/@qorechain/rdk/dist/index.d.ts`, `@qorechain/qoreseal/dist/envelope-BVh3J8rX.d.ts`, and `go doc github.com/qorechain/qorechain-rdk/packages/go` before writing implementation code so `AnchorSignBytesV2`, `WithdrawalsTree` (`v2`), and `QoreSeal` envelopes matched QoreChain's exact wire formats across TypeScript and Go.
2. **Cross-Language Cryptographic Interoperability:**
   - The TypeScript sequencer (`src/medvault/demo-flow.ts`) emits `artifacts/latest-batch.json` containing ML-KEM-1024 / AES-GCM sealed batches, SHAKE-256 v2 withdrawal proofs, and ML-DSA-87 signatures.
   - The independent Go watchtower (`watchtower-go/main.go`) consumes the exact JSON artifact and re-verifies every cryptographic primitive using Cloudflare CIRCL / QoreChain's Go bindings (`go test -v ./...`).
3. **Adversarial Tamper Testing:**
   - Automated Vitest (`test/medvault.test.ts`) and Go tests (`watchtower-go/main_test.go`) mutate `anchorSignatureHex`, `stateRoot`, `withdrawalsRoot`, `sealedBlobBase64`, and withdrawal amounts to confirm both verifiers reject every forged input.

---

## 3. Files Authored During the Hackathon
- `src/medvault/types.ts` — Strongly typed clinical checkpoint, withdrawal proof, and batch artifact schemas
- `src/medvault/vault.ts` — ML-KEM-1024 checkpoint sealing & `EpochKeyManager` member revocation
- `src/medvault/ledger.ts` — Deterministic state root, v2 withdrawal Merkle proofs, ML-DSA-87 signing & verification
- `src/medvault/demo-flow.ts` — End-to-end demo & live `qorechain-diana` testnet query
- `src/server.ts` & `public/index.html` — Interactive MedVault Rollup Console
- `watchtower-go/main.go` & `watchtower-go/main_test.go` — Independent Go watchtower & fraud-detection tests
- `test/medvault.test.ts` — Vitest post-quantum & tamper-detection suite
- `THREAT_MODEL.md`, `README.md`, `AI_USAGE.md`, and `assets/cover.png`
