package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Kurum, ortak vektörlerdeki (../signed-statements, planRefused) kabul edilen planları kabul eder ve diğerlerini reddeder:
 * protokol, yeniden yapılandırma eşiği, girdi kontrolü ve karşılaştırma değeri sorgu anlamından yeniden türetilir.
 */
class QueryPlanTest {

    private static final JsonNode V = SignedStatementsVectorsTest.load();

    @Test
    void acceptsPlansThatFollowTheQuerySemantics() {
        for (JsonNode a : V.path("planRefused").path("accepted")) {
            String statement = a.path("canonical").asText();
            QueryPlan plan = QueryPlan.accept(statement, a.path("parties").asInt());
            assertEquals(SignedStatements.sha256Hex(statement), plan.planHash(), a.toString());
            assertEquals(QuerySemantics.reconstructionThreshold(a.path("parties").asInt()), plan.reconstructionThreshold());
        }
        QueryPlan ratio = QueryPlan.accept(V.path("statements").path("plan").path("canonical").asText(), 3);
        assertEquals("malicious-shamir", ratio.engineProtocol());
        assertEquals(List.of("kar", "gelir"), ratio.columns());
        assertEquals("1000", ratio.spec().compareValue());
        assertEquals("", QueryPlan.accept(V.path("statements").path("planLocal").path("canonical").asText(), 1).engineProtocol());
    }

    @Test
    void refusesPlansThatDoNotFollowTheQuerySemantics() {
        for (JsonNode r : V.path("planRefused").path("refused")) {
            ResponseStatusException e = assertThrows(ResponseStatusException.class,
                    () -> QueryPlan.accept(r.path("canonical").asText(), r.path("parties").asInt()), r.toString());
            assertEquals(400, e.getStatusCode().value(), r.toString());
        }
    }

    @Test
    void refusesMalformedPlanStatements() {
        for (JsonNode r : V.path("rejected")) {
            if (r.path("statement").asText().equals("plan")) {
                assertThrows(ResponseStatusException.class, () -> QueryPlan.accept(r.path("canonical").asText(), 3), r.toString());
            }
        }
        assertThrows(ResponseStatusException.class, () -> QueryPlan.accept(null, 3));
    }
}
