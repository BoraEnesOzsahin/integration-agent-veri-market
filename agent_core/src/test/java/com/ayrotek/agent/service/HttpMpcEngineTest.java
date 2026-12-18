package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** Motor uyarlayıcısı yerel bir HTTP sunucusuna karşı: taraf numarası kayması, istek gövdesi ve 409/502 eşlemesi. */
class HttpMpcEngineTest {

    private final ObjectMapper json = new ObjectMapper();
    private final Map<String, JsonNode> received = new ConcurrentHashMap<>();
    private final Map<String, Integer> statusFor = new ConcurrentHashMap<>();
    private final Map<String, String> replyFor = new ConcurrentHashMap<>();
    private HttpServer server;
    private HttpMpcEngine engine;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/api/v1/mpc/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            received.put(path, json.readTree(exchange.getRequestBody()));
            byte[] body = replyFor.getOrDefault(path, "{}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(statusFor.getOrDefault(path, 200), body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        engine = new HttpMpcEngine("http://127.0.0.1:" + server.getAddress().getPort() + "/");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static MpcEngine.Query thresholdQuery() {
        return new MpcEngine.Query("SUM", "THRESHOLD", ">=", "500");
    }

    @Test
    void prepareShiftsPartyIdToZeroBasedAndReturnsTheCertificate() {
        replyFor.put("/api/v1/mpc/party-prepare", "{\"certPem\":\"PEM-3\"}");
        String cert = engine.prepare(new MpcEngine.Prepare("q-1", 3, 3, "malicious-shamir", thresholdQuery(), true, 1234),
                Duration.ofSeconds(5));
        assertEquals("PEM-3", cert);
        JsonNode body = received.get("/api/v1/mpc/party-prepare");
        assertEquals(2, body.path("partyId").asInt(), "MP-SPDZ tarafları 0'dan başlar");
        assertEquals(3, body.path("numParties").asInt());
        assertEquals(">=", body.path("comparator").asText());
        assertEquals("500", body.path("compareValue").asText());
        assertTrue(body.path("inputCheck").asBoolean());
        assertEquals(1234, body.path("deadline").asLong());
    }

    @Test
    void runShiftsCertificateKeysAndSendsNumbersAsDecimalStrings() {
        replyFor.put("/api/v1/mpc/party-run", "{\"maskedResult\":\"98765\"}");
        BigInteger big = BigInteger.ONE.shiftLeft(200);
        String masked = engine.run(new MpcEngine.Run("q-2", 1, 2, 2, "semi2k", new MpcEngine.Query("SUM", "VALUE", null, null),
                BigInteger.valueOf(42), BigInteger.ZERO, false, List.of(), List.of(), big, List.of("a", "b"),
                Map.of(1, "PEM-1", 2, "PEM-2"), 14000, 99), Duration.ofSeconds(5));
        assertEquals("98765", masked);
        JsonNode body = received.get("/api/v1/mpc/party-run");
        assertEquals(0, body.path("partyId").asInt());
        assertEquals("PEM-1", body.path("certs").path("0").asText());
        assertEquals("PEM-2", body.path("certs").path("1").asText());
        assertEquals("42", body.path("input").asText());
        assertEquals(big.toString(), body.path("mask").asText(), "maske hassasiyet kaybı olmadan ondalık metin gider");
        assertFalse(body.has("comparator"), "değer sorgusunda karşılaştırma gönderilmez");
    }

    @Test
    void partyThatDoesNotOpenTheResultGetsNull() {
        replyFor.put("/api/v1/mpc/party-run", "{\"maskedResult\":null}");
        assertNull(engine.run(new MpcEngine.Run("q-3", 2, 3, 2, "malicious-shamir", thresholdQuery(), BigInteger.ONE, BigInteger.ZERO,
                true, List.of(BigInteger.TWO), List.of(List.of("1"), List.of("2"), List.of("3")), BigInteger.TEN, List.of("a", "b", "c"),
                Map.of(), 14000, 99), Duration.ofSeconds(5)));
    }

    @Test
    void engineRefusalIsConflictWithItsMessageAndOtherErrorsAreBadGateway() {
        statusFor.put("/api/v1/mpc/party-prepare", 409);
        replyFor.put("/api/v1/mpc/party-prepare", "{\"error\":\"Taraflar devreye aynı eşik değerini girmedi\"}");
        ResponseStatusException conflict = assertThrows(ResponseStatusException.class, () -> engine.prepare(
                new MpcEngine.Prepare("q-4", 1, 3, "malicious-shamir", thresholdQuery(), true, 99), Duration.ofSeconds(5)));
        assertEquals(409, conflict.getStatusCode().value());
        assertEquals("Taraflar devreye aynı eşik değerini girmedi", conflict.getReason());

        statusFor.put("/api/v1/mpc/party-prepare", 500);
        ResponseStatusException failure = assertThrows(ResponseStatusException.class, () -> engine.prepare(
                new MpcEngine.Prepare("q-4", 1, 3, "malicious-shamir", thresholdQuery(), true, 99), Duration.ofSeconds(5)));
        assertEquals(502, failure.getStatusCode().value());
    }

    @Test
    void abortReportsWhetherTheEngineConfirmed() {
        assertTrue(engine.abort("q-5"));
        assertEquals("q-5", received.get("/api/v1/mpc/party-abort").path("jobId").asText());
        statusFor.put("/api/v1/mpc/party-abort", 500);
        assertFalse(engine.abort("q-5"));
        server.stop(0);
        assertFalse(engine.abort("q-5"), "motora ulaşılamazsa iptal onaylanmaz");
    }
}
