# Signed statements

`signed-statements.json` lists every signed statement in Veri Marketi: who signs it, who reads it, its field order and its
exact canonical string, plus strings a reader must reject. Fields are joined with `|`, so no field may contain `|`
(otherwise the field boundaries could shift under the same signature). Every coordinator-signed statement and the query
plan start with their type and version (`job1`, `run1`, `abort1`, `plan1`), so a signature for one type is never
accepted as another.

| Statement | Signer → reader | Owner and test |
|---|---|---|
| `plan1` (write) | Query-to-Crypto → coordinator, agent, browser | `query_to_crypto_service/.../planner/QueryCompiler.java`, `QueryCompilerTest` |
| `plan1` (read), `job1`, `run1`, `abort1`, node statements (check) | coordinator → agent | `mpc_coordinator_service/.../service/ExecutionPlan.java`, `SignedStatements.java`, `ExecutionPlanTest`, `SignedStatementsVectorsTest` |
| the same (read), `v5` attestation, `zkpproof` (sign) | agent | `agent_core/.../service/SignedStatements.java`, `QueryPlan.java`, `SignedStatementsVectorsTest`, `QueryPlanTest` |
| `node-register`, `node-heartbeat` (sign) | manager → coordinator | `manager_service/.../service/SignedStatements.java`, `SignedStatementsVectorsTest` |
| `plan1`, `v5` attestation, `zkpproof`, commitments field (read) | institution → consumer's independent verifier | `consumer_verifier/src/consumer-crypto.js`, `consumer_verifier/test/consumer-crypto.test.mjs` |

## The query plan

`plan1` carries only the meaning of a query: semantics version, protocol, number of institutions, reconstruction threshold,
input check, dataset, target and denominator column, operation, output mode, comparator, threshold value and compare value.
Its SHA-256 is the `planHash`. Query-to-Crypto is its only author; the platform and the coordinator carry it unchanged.
Each institution re-derives the protocol, reconstruction threshold, input check and compare value from the query semantics
for the number of institutions in the job, refuses a plan that differs (`planRefused` lists the cases every reader must
refuse), and signs the `planHash` in its `v5` attestation. A single-institution query uses the same `job1` and `run1`
statements as an MPC query (`jobLocal`); there is no separate single-institution statement. The consumer's browser recomputes the hash, applies the same checks and accepts only attestations that sign the
hash the consumer approved.

The file lives in the agent folder so that the agent repository carries it; the other services' tests read it from here.
Changing a statement means a new version tag, updated vectors, and all signers and readers deployed together.
