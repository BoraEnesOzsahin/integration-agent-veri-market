# Query semantics

`query-semantics.json` defines what a query means numerically: protocol and reconstruction threshold per institution
count, the columns each operation reads, threshold syntax, compare values, input bounds and the exact result of every
query shape. Five implementations apply these rules separately, and each must reproduce the vectors exactly:

| Implementation | Test |
|---|---|
| Query-to-Crypto (`QuerySemantics`) | `query_to_crypto_service/src/test/java/com/ayrotek/q2c/semantics/QuerySemanticsVectorsTest.java` |
| Coordinator (`ExecutionPlan`) | `mpc_coordinator_service/src/test/java/com/ayrotek/coordinator/service/ExecutionPlanTest.java` |
| Agent (`QuerySemantics`) | `integration_agent_node/agent_core/src/test/java/com/ayrotek/agent/service/QuerySemanticsVectorsTest.java` |
| MP-SPDZ engine | `integration_agent_node/mpc_engine/tests/test_semantics.py`; real MPC jobs: `tests/test_parties.py` (engine image) |
| Consumer's independent verifier (`consumer_verifier/src/consumer-crypto.js`) | `consumer_verifier/test/consumer-crypto.test.mjs` (`node --test`) |

The file lives in the agent folder so that the agent repository carries it; the other services' tests read it from
here. Institutions sign the `version` in every result attestation, and the browser rejects any other version. Any rule
change needs a new version, updated vectors, and all five implementations deployed together.
