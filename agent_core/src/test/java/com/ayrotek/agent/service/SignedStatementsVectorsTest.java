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
        for (String name : List.of("job", "jobRing")) {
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
    void rebuildsRunAndPipeAndReadsAbort() {
        JsonNode r = ex("run");
        assertEquals(canonical("run"), SignedStatements.run(r.path("jobId").asText(), r.path("engineProtocol").asText(),
                r.path("reconstructionThreshold").asInt(), r.path("basePort").asInt(), r.path("consumerPublicKey").asText(),
                intMap(r.path("certs"))));
        JsonNode p = ex("pipe");
        assertEquals(p.path("deadline").asLong(), SignedStatements.pipeDeadline(canonical("pipe")));
        List<String> own = new java.util.ArrayList<>();
        p.path("commitments").get(0).forEach(v -> own.add(v.asText()));
        String field = SignedStatements.pipeCommitments(canonical("pipe"));
        assertEquals(List.of(own), SignedStatements.parseCommitments(field, 1, own.size()));
        assertEquals(canonical("pipe"), SignedStatements.pipe(p.path("jobId").asText(), p.path("deadline").asLong(),
                p.path("consumerPublicKey").asText(), p.path("datasetName").asText(), p.path("targetMetric").asText(),
                p.path("denominatorMetric").asText(), p.path("operation").asText(), p.path("outputMode").asText(),
                p.path("comparator").asText(), p.path("thresholdValue").asText(), field));
        JsonNode a = ex("abort");
        assertEquals(a.path("validUntil").asLong(), SignedStatements.parseAbort(canonical("abort"), a.path("jobId").asText()));
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseAbort(canonical("abort"), "q-other"));
    }

    @Test
    void signsAttestationsAndProofPackages() {
        JsonNode a = ex("attestation");
        assertEquals(canonical("attestation"), SignedStatements.attestation(a.path("institution").asText(), a.path("jobId").asText(),
                a.path("partyId").asInt(), a.path("parties").asInt(), a.path("reconstructionThreshold").asInt(), a.path("protocol").asText(),
                a.path("datasetName").asText(), a.path("targetMetric").asText(), a.path("denominatorMetric").asText(),
                a.path("operation").asText(), a.path("outputMode").asText(), a.path("comparator").asText(), a.path("thresholdValue").asText(),
                a.path("compareValue").asText(), a.path("semanticsVersion").asText(), a.path("consumerPublicKey").asText(),
                a.path("encryptedMask").asText(), a.path("maskedResult").asText(), a.path("inputCheck").asText()));
        assertEquals(V.path("inputCheck").path("value").asText(), SignedStatements.inputCheck(V.path("inputCheck").path("field").asText()));
        assertEquals("", SignedStatements.inputCheck(""));
        JsonNode z = ex("zkpProof");
        assertEquals(canonical("zkpProof"), SignedStatements.zkpProof(z.path("institution").asText(), z.path("jobId").asText(),
                z.path("proofPackage").asText()));
    }

    @Test
    void rejectsOldMalformedOrForeignStatements() {
        for (JsonNode r : V.path("rejected")) {
            String statement = r.path("statement").asText();
            String text = r.path("canonical").asText();
            switch (statement) {
                case "job" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseJob(text), r.toString());
                case "abort" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.parseAbort(text, "q-1f2e"), r.toString());
                case "pipe" -> assertThrows(IllegalArgumentException.class, () -> SignedStatements.pipeDeadline(text), r.toString());
                default -> { } // tarayıcının okuduğu bildirimler JS testinde
            }
        }
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.pipeDeadline(canonical("run")));
        assertThrows(IllegalArgumentException.class, () -> SignedStatements.pipe("q", 1, "k", "kar|analizi", "m", "", "SUM", "VALUE", "", "", "1=1"));
    }
}
