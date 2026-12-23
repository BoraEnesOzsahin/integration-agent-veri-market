package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.AgentEngineInit;
import com.ayrotek.agent.controller.IntegrationAgentController.AgentEngineRunRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Koordinatörden gelen her isteğin yetkisi: sabitlenmiş koordinatör anahtarıyla imza ve imzalı bildirimin istekle uyuşması.
 * Bildirim biçimleri {@link SignedStatements}'tedir; burada imza, süre ve istekle eşleşme denetlenir (bir işin ikinci kez
 * çalıştırılmasını {@link MpcPartySession} reddeder). Uymayan istek HTTP 403 ile reddedilir.
 */
@Component
public class CoordinatorManifests {

    private final PublicKey coordinatorKey;

    /** coordinatorPublicKeyHex: koordinatörün Ed25519 açık anahtarı (X.509, hex); GET koordinatör/api/v1/vc/platform-public-key */
    public CoordinatorManifests(@Value("${agent.coordinator.public-key:}") String coordinatorPublicKeyHex) {
        if (coordinatorPublicKeyHex == null || coordinatorPublicKeyHex.isBlank()) {
            throw new IllegalStateException("AGENT_COORDINATOR_PUBLIC_KEY gerekli.");
        }
        try {
            this.coordinatorKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(HexFormat.of().parseHex(coordinatorPublicKeyHex.trim())));
        } catch (Exception e) {
            throw new IllegalStateException("AGENT_COORDINATOR_PUBLIC_KEY geçersiz: " + e.getMessage(), e);
        }
    }

    static ResponseStatusException forbidden(String message) {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, message);
    }

    private void verifySignature(String payload, String sigHex, String what) {
        if (payload == null || sigHex == null || payload.isBlank() || sigHex.isBlank()) {
            throw forbidden("İmzalı " + what + " zorunlu.");
        }
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(coordinatorKey);
            sig.update(payload.getBytes(StandardCharsets.UTF_8));
            if (!sig.verify(HexFormat.of().parseHex(sigHex.trim()))) {
                throw forbidden("İş bildirimi imzası geçersiz.");
            }
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw forbidden("İş bildirimi doğrulanamadı: " + e.getMessage());
        }
    }

    /**
     * İş bildirimi (job1): imza, süre, iş kimliği ve taraf adreslerinin istekle eşleşmesi. Kurum sayısı, eşik, taraf adresleri ve
     * taahhütler yalnızca imzalı bildirimden kabul edilir; plan bunlarla {@link MpcPartySession} içinde karşılaştırılır. Bitiş
     * işin süre sınırıdır.
     */
    public SignedStatements.Job verifyJob(AgentEngineInit init, String jobId) {
        String manifest = init.jobManifest();
        verifySignature(manifest, init.jobManifestSignature(), "iş bildirimi (jobManifest)");
        SignedStatements.Job job;
        try {
            job = SignedStatements.parseJob(manifest);
        } catch (IllegalArgumentException e) {
            throw forbidden("İş bildirimi bozuk: " + e.getMessage());
        }
        if (!job.jobId().equals(jobId)) {
            throw forbidden("İş bildirimi istekle uyuşmuyor (jobId).");
        }
        if (job.deadline() < Instant.now().getEpochSecond()) {
            throw forbidden("İş bildirimi süresi dolmuş.");
        }
        Map<Integer, String> asked = new HashMap<>();
        if (init.peerEndpoints() != null) {
            init.peerEndpoints().forEach((k, v) -> asked.put(k, v.replaceAll("/+$", "")));
        }
        if (!asked.equals(job.peers())) {
            throw forbidden("peerEndpoints imzalı bildirimle uyuşmuyor.");
        }
        if (job.commitments().isEmpty()) {
            throw forbidden("İş bildiriminde yayınlanmış taahhütler yok.");
        }
        return job;
    }

    /** Çalışma bildirimi (run1): imza ve hazırlıktaki protokol/eşik ile istekteki port, tüketici anahtarı ve sertifikalarla eşleşme. */
    public void verifyRun(AgentEngineRunRequest request, String jobId, String engineProtocol, int reconstructionThreshold) {
        String manifest = request.runManifest();
        verifySignature(manifest, request.runManifestSignature(), "çalışma bildirimi (runManifest)");
        String expected;
        try {
            expected = SignedStatements.run(jobId, engineProtocol, reconstructionThreshold, request.basePort(), request.consumerPublicKey(),
                    request.certs());
        } catch (IllegalArgumentException | NullPointerException e) {
            expected = null;
        }
        if (!manifest.equals(expected)) {
            throw forbidden("Çalışma bildirimi istekle uyuşmuyor.");
        }
    }

    /** İptal bildirimi (abort1): imza, iş ve geçerlilik; geçerlilik sonunu (epoch sn) döner. */
    public long verifyAbort(String jobId, String manifest, String sigHex) {
        verifySignature(manifest, sigHex, "iptal bildirimi");
        long validUntil;
        try {
            validUntil = SignedStatements.parseAbort(manifest, jobId);
        } catch (IllegalArgumentException e) {
            validUntil = -1;
        }
        if (validUntil < Instant.now().getEpochSecond()) {
            throw forbidden("İptal bildirimi istekle uyuşmuyor veya süresi dolmuş.");
        }
        return validUntil;
    }

    /** Taahhüt alanındaki bu tarafın taahhütleri, sütun adlarıyla; bozuk alan HTTP 403. */
    public static Map<String, String> commitmentsOf(String commitmentsField, int parties, int partyId, List<String> columns) {
        List<List<String>> all;
        try {
            all = SignedStatements.parseCommitments(commitmentsField, parties, columns.size());
        } catch (IllegalArgumentException e) {
            throw forbidden(e.getMessage());
        }
        Map<String, String> published = new LinkedHashMap<>();
        for (int c = 0; c < columns.size(); c++) {
            published.put(columns.get(c), all.get(partyId - 1).get(c));
        }
        return published;
    }
}
