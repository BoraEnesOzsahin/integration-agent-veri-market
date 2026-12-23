package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/** Ajan, ortak bildirim vektörlerini (../signed-statements) birebir okur ve üretir; bozuk veya eski biçimi reddeder. */
class SignedStatementsVectorsTest {

    private static final JsonNode V = load();

    static JsonNode load() {
        Path file = Path.of("..", "signed-statements", "signed-statements.json");
        try {
            return new ObjectMapper().readTree(Files.readString(file));
        } catch (IOException e) {
            throw new IllegalStateException("Ortak bildirim vektörleri okunamadı: " + file.toAbsolutePath(), e);
        }
    }

    private static JsonNode ex(String statement) {
        return V.path("statements").path(statement).path("example");
    }

    private static String canonical(String statement) {
        return V.path("statements").path(statement).path("canonical").asText();
    }

    private static Map<Integer, String> intMap(JsonNode node) {
        Map<Integer, String> m = new TreeMap<>();
        node.fields().forEachRemaining(e -> m.put(Integer.parseInt(e.getKey()), e.getValue().asText()));
        return m;
    }

    @Test
    void readsJobManifests() {
        for (String name : List.of("job", "jobRing", "jobLocal")) {
            JsonNode e = ex(name);
            SignedStatements.Job job = SignedStatements.parseJob(canonical(name));
            assertEquals(e.path("jobId").asText(), job.jobId());
            assertEquals(e.path("reconstructionThreshold").asInt(), job.reconstructionThreshold());
            assertEquals(e.path("parties").asInt(), job.parties());
            assertEquals(e.path("deadline").asLong(), job.deadline());
            assertEquals(intMap(e.path("peers")), job.peers());
            List<List<String>> want = new java.util.ArrayList<>();
            e.path("commitments").forEach(p -> {
                List<String> values = new java.util.ArrayList<>();
                p.forEach(v -> values.add(v.asText()));
                want.add(values);
            });
            if (!want.isEmpty()) {
                assertEquals(want, SignedStatements.parseCommitments(job.commitments(), job.parties(), want.get(0).size()));
            } else {
                assertEquals("", job.commitments());
            }
        }
    }

    @Test
    void rebuildsRunAndReadsAbort() {
        JsonNode r = ex("run");
        assertEquals(canonical("run"), SignedStatements.run(r.path("jobId").asText(), r.path("engineProtocol").asText(),
                r.path("reconstructionThreshold").asInt(), r.path("basePort").asInt(), r.path("consumerPublicKey").asText(),
                intMap(r.path("certs"))));
        JsonNode a = ex("abort");
        assertEquals(a.path("validUntil").asLong(), SignedStatements.parseAbort(canonical("abort"), a.path("jobId").asText()));
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseAbort(canonical("abort"), "q-other"));
    }

    @Test
    void signsAttestationsAndProofPackages() {
        JsonNode a = ex("attestation");
        assertEquals(canonical("attestation"), SignedStatements.attestation(a.path("institution").asText(), a.path("jobId").asText(),
                a.path("partyId").asInt(), a.path("planHash").asText(), a.path("consumerPublicKey").asText(),
                a.path("encryptedMask").asText(), a.path("maskedResult").asText(), a.path("inputCheck").asText()));
        assertEquals(V.path("statements").path("plan").path("planHash").asText(), a.path("planHash").asText());
        assertEquals(V.path("inputCheck").path("value").asText(), SignedStatements.inputCheck(V.path("inputCheck").path("field").asText()));
        assertEquals("", SignedStatements.inputCheck(""));
        JsonNode z = ex("zkpProof");
        assertEquals(canonical("zkpProof"), SignedStatements.zkpProof(z.path("institution").asText(), z.path("jobId").asText(),
                z.path("proofPackage").asText()));
    }

    @Test
    void readsPlansAndHashesTheirStatement() {
        for (String name : List.of("plan", "planRing", "planLocal")) {
            JsonNode s = V.path("statements").path(name);
            JsonNode e = s.path("example");
            SignedStatements.Plan plan = SignedStatements.parsePlan(s.path("canonical").asText());
            assertEquals(new SignedStatements.Plan(e.path("semanticsVersion").asText(), e.path("protocol").asText(), e.path("parties").asInt(),
                    e.path("reconstructionThreshold").asInt(), e.path("inputCheck").asBoolean(), e.path("datasetName").asText(),
                    e.path("targetMetric").asText(), e.path("denominatorMetric").asText(), e.path("operation").asText(),
                    e.path("outputMode").asText(), e.path("comparator").asText(), e.path("thresholdValue").asText(),
                    e.path("compareValue").asText()), plan, name);
            assertEquals(s.path("planHash").asText(), SignedStatements.sha256Hex(s.path("canonical").asText()), name);
        }
    }

    @Test
    void rejectsOldMalformedOrForeignStatements() {
        for (JsonNode r : V.path("rejected")) {
            String statement = r.path("statement").asText();
            String text = r.path("canonical").asText();
            switch (statement) {
                case "job" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseJob(text), r.toString());
                case "abort" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseAbort(text, "q-1f2e"), r.toString());
                case "plan" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.parsePlan(text), r.toString());
                default -> { } // tarayıcının okuduğu bildirimler JS testinde
            }
        }
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.parsePlan(canonical("job")));
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.run("q|1", "semi2k", 2, 1, "k", Map.of(1, "c")));
    }
}
