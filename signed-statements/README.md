# Signed statements

`signed-statements.json` lists every signed statement in Veri Marketi: who signs it, who reads it, its field order and its
exact canonical string, plus strings a reader must reject. Fields are joined with `|`, so no field may contain `|`
(otherwise the field boundaries could shift under the same signature). Every coordinator-signed statement starts with its
type and version (`job1`, `run1`, `pipe2`, `abort1`), so a signature for one type is never accepted as another.

| Statement | Signer → reader | Owner and test |
|---|---|---|
| `job1`, `run1`, `pipe2`, `abort1`, node statements (check) | coordinator → agent | `mpc_coordinator_service/.../service/SignedStatements.java`, `SignedStatementsVectorsTest` |
| the same (read), `v4` attestation, `zkpproof` (sign) | agent | `agent_core/.../service/SignedStatements.java`, `SignedStatementsVectorsTest` |
| `node-register`, `node-heartbeat` (sign) | manager → coordinator | `manager_service/.../service/SignedStatements.java`, `SignedStatementsVectorsTest` |
| `v4` attestation, `zkpproof`, commitments field (read) | institution → browser | `platform_service/.../static/consumer-crypto.js`, `src/test/js/consumer-crypto.test.mjs` |

The file lives in the agent folder so that the agent repository carries it; the other services' tests read it from here.
Changing a statement means a new version tag, updated vectors, and all signers and readers deployed together.
