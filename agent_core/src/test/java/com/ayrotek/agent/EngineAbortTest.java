package com.ayrotek.agent;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.HexFormat;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** İptal yalnızca koordinatör imzasıyla ve süresi içinde kabul edilir; iptal edilen iş sonradan hazırlanamaz. */
@SpringBootTest
@AutoConfigureMockMvc
class EngineAbortTest {

    private static final KeyPair COORDINATOR = generate();

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("agent.institution-id", () -> "Kurum_Test");
        registry.add("agent.institution-name", () -> "Test Kurumu");
        registry.add("agent.coordinator.public-key", () -> HexFormat.of().formatHex(COORDINATOR.getPublic().getEncoded()));
        // Motor yok: iptal yine de ajan tarafında uygulanır
        registry.add("agent.mpc.engine-url", () -> "http://127.0.0.1:9");
    }

    @Autowired
    private MockMvc mockMvc;

    private static String sign(String payload) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(COORDINATOR.getPrivate());
        s.update(payload.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(s.sign());
    }

    private static String abortBody(String jobId, String manifest, String signature) {
        return "{\"jobId\":\"" + jobId + "\",\"abortManifest\":\"" + manifest + "\",\"abortManifestSignature\":\"" + signature + "\"}";
    }

    @Test
    void signedAbortIsAcceptedAndBlocksALatePrepare() throws Exception {
        String manifest = "abort1|q-1|" + (Instant.now().getEpochSecond() + 120);
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-1", manifest, sign(manifest))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ABORTED"))
                .andExpect(jsonPath("$.engineCleaned").value(false));
        // Aynı iptal tekrar gelebilir
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-1", manifest, sign(manifest))))
                .andExpect(status().isOk());

        // İptalden sonra gelen hazırlık, imzası geçerli olsa da reddedilir
        long deadline = Instant.now().getEpochSecond() + 120;
        String jobManifest = "job1|q-1|2|2|" + deadline + "|1=http://a:8083,2=http://b:8083|1=11,2=22";
        String prepare = "{\"protocol\":\"semi2k\",\"init\":{\"jobId\":\"q-1\",\"partyId\":1,\"threshold\":2,\"totalParties\":2,"
                + "\"datasetName\":\"t\",\"targetMetric\":\"m\",\"peerEndpoints\":{\"1\":\"http://a:8083\",\"2\":\"http://b:8083\"},"
                + "\"jobManifest\":\"" + jobManifest + "\",\"jobManifestSignature\":\"" + sign(jobManifest) + "\"}}";
        mockMvc.perform(post("/api/v1/agent/mpc/engine/prepare").contentType(MediaType.APPLICATION_JSON).content(prepare))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("İş q-1 iptal edildi; sonuç üretilmedi."));
    }

    @Test
    void unsignedTamperedOrExpiredAbortsAreRejected() throws Exception {
        long later = Instant.now().getEpochSecond() + 120;
        String manifest = "abort1|q-2|" + later;
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-2", manifest, "")))
                .andExpect(status().isForbidden());
        // Başka bir işin iptal imzası bu işi durduramaz
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-3", manifest, sign(manifest))))
                .andExpect(status().isForbidden());
        String tampered = "abort1|q-2|" + (later + 1);
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-2", tampered, sign(manifest))))
                .andExpect(status().isForbidden());
        String expired = "abort1|q-2|" + (Instant.now().getEpochSecond() - 1);
        mockMvc.perform(post("/api/v1/agent/mpc/engine/abort").contentType(MediaType.APPLICATION_JSON)
                        .content(abortBody("q-2", expired, sign(expired))))
                .andExpect(status().isForbidden());
    }
}
