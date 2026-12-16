package com.ayrotek.agent.manager.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** Yöneticinin imzaladığı düğüm bildirimleri ortak vektörlerle (../signed-statements) birebir aynı olmalı. */
class SignedStatementsVectorsTest {

    @Test
    void nodeStatementsMatchTheSharedVectors() throws Exception {
        JsonNode s = new ObjectMapper().readTree(Files.readString(Path.of("..", "signed-statements", "signed-statements.json")))
                .path("statements");
        JsonNode r = s.path("nodeRegister").path("example");
        assertEquals(s.path("nodeRegister").path("canonical").asText(), SignedStatements.nodeRegister(r.path("nodeId").asText(),
                r.path("institutionName").asText(), r.path("agentUrl").asText(), r.path("managerUrl").asText(),
                r.path("supportedDatasets").asText(), r.path("timestamp").asLong()));
        JsonNode h = s.path("nodeHeartbeat").path("example");
        assertEquals(s.path("nodeHeartbeat").path("canonical").asText(),
                SignedStatements.nodeHeartbeat(h.path("nodeId").asText(), h.path("timestamp").asLong()));
    }

    @Test
    void separatorInsideAFieldIsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> SignedStatements.nodeRegister("N-1", "Kurum A|http://evil", "http://a", "http://m", "d", 1L));
    }
}
