package com.ayrotek.agent.manager.service;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Yönetici ajanın kimliğini ve paylaşım listesini ajandan okur; ayrışan anahtar veya kurum kayda engeldir. */
class LocalAgentTest {

    private HttpServer server;
    private volatile int status = 200;
    private volatile String reply = "{}";
    private LocalAgent agent;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/api/v1/panel/node-identity", exchange -> {
            byte[] body = reply.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        agent = new LocalAgent("http://127.0.0.1:" + server.getAddress().getPort() + "/");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void readsTheAgentsKeyAndSortedDatasetsAndDropsMalformedNames() {
        reply = "{\"institutionId\":\"Kurum_A\",\"publicKeyHex\":\"ABCDEF01\",\"datasets\":[\"satis_2026\",\"ciro\",\"Kötü Ad\",\"x;y\"]}";
        LocalAgent.View view = agent.view().orElseThrow();
        assertEquals("Kurum_A", view.institutionId());
        assertEquals("abcdef01", view.publicKeyHex());
        assertEquals(List.of("ciro", "satis_2026"), view.datasets());
        assertEquals("ciro,satis_2026", view.supportedDatasets());
    }

    @Test
    void unreachableOrBrokenAgentGivesNoView() {
        reply = "{\"institutionId\":\"Kurum_A\",\"publicKeyHex\":\"not-hex\",\"datasets\":[]}";
        assertTrue(agent.view().isEmpty());
        status = 500;
        reply = "{\"institutionId\":\"Kurum_A\",\"publicKeyHex\":\"ab\",\"datasets\":[]}";
        assertTrue(agent.view().isEmpty());
        server.stop(0);
        assertTrue(agent.view().isEmpty());
    }

    @Test
    void differentKeyOrInstitutionIsAMismatch() {
        LocalAgent.View view = new LocalAgent.View("Kurum_A", "abcdef01", List.of());
        assertTrue(LocalAgent.mismatch(view, "kurum_a", "ABCDEF01").isEmpty(), "aynı kurum ve anahtar (harf duyarsız)");
        assertTrue(LocalAgent.mismatch(view, "Kurum_A", "abcdef02").orElseThrow().contains("AGENT_SIGNING_KEY_FILE"));
        assertTrue(LocalAgent.mismatch(view, "Kurum_B", "abcdef01").orElseThrow().contains("AGENT_ID"));
    }
}
