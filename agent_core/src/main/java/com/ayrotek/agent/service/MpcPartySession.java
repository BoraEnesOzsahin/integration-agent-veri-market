package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Kurumun bir MPC işindeki tarafı: hazırlık, çalıştırma ve iptal. Oturum (girdi, maske, sertifika, süre sınırı) hazırlıktan
 * çalıştırmaya kadar burada tutulur ve en geç işin süre sınırında düşer; iptal edilen iş süre sınırına kadar hatırlanır ve
 * geç gelen hazırlık veya çalıştırma reddedilir.
 *
 * Her istek koordinatör imzasıyla ({@link CoordinatorManifests}) gelir; girdi kurumun bu veri setinde yayınladığı veridir
 * ({@link PublicationService}); MP-SPDZ motoruna yalnızca {@link MpcEngine} üzerinden gidilir.
 */
@Service
public class MpcPartySession {

    private static final Logger log = LoggerFactory.getLogger(MpcPartySession.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Hazırlıktan çalıştırmaya taşınan, yalnızca bu makinede kalan durum. */
    private record Session(BigInteger input, BigInteger denominator, BigInteger mask, String protocol, int partyId, int parties,
                           int reconstructionThreshold, List<String> hosts, String certPem, long deadline, String datasetName,
                           String targetMetric, QuerySpec spec, List<BigInteger> salts, List<List<String>> commitments, String inputCheck) {}

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Long> abortedJobs = new ConcurrentHashMap<>();

    private final MpcEngine engine;
    private final CoordinatorManifests manifests;
    private final PublicationService publication;
    private final InstitutionData data;
    private final AgentZkpProverService prover;
    private final AgentCryptoService crypto;
    private final ResultAttestor attestor;
    private final String institutionId;

    public MpcPartySession(MpcEngine engine, CoordinatorManifests manifests, PublicationService publication, InstitutionData data,
                           AgentZkpProverService prover, AgentCryptoService crypto, ResultAttestor attestor,
                           @Value("${agent.institution-id}") String institutionId) {
        this.engine = engine;
        this.manifests = manifests;
        this.publication = publication;
        this.data = data;
        this.prover = prover;
        this.crypto = crypto;
        this.attestor = attestor;
        this.institutionId = institutionId;
    }

    /**
     * Hazırlık: imzalı iş bildirimi, plan, yayınlanmış veri ve kimlik kanıtı denetlenir; motor işe özel sertifikayı üretir.
     * Shamir'de devre ayrıca girdiyi yayınlanmış taahhütle doğrulayacağı için tuzlar oturuma alınır.
     */
    public AgentEnginePrepareResponse prepare(AgentEnginePrepareRequest request) {
        if (request == null || request.init() == null) {
            throw new IllegalArgumentException("JobId boş olamaz!");
        }
        AgentEngineInit init = request.init();
        String jobId = requireName(init.jobId(), "JobId");
        SignedStatements.Job job = manifests.verifyJob(init, jobId);
        if (isAborted(jobId)) {
            throw aborted(jobId);
        }
        data.requireConnected();
        String protocol = request.protocol();
        if (!"malicious-shamir".equals(protocol) && !"semi2k".equals(protocol)) {
            throw new IllegalArgumentException("Desteklenmeyen MPC protokolü: " + protocol);
        }
        int n = init.totalParties();
        int partyId = init.partyId();
        List<String> hosts = hosts(init, n);

        QuerySpec spec = QuerySpec.of(init.operation(), init.denominatorMetric(), init.outputMode(), init.comparator(), init.thresholdValue());
        spec.requirePlan(init.compareValue(), init.semanticsVersion());
        String datasetName = requireName(init.datasetName(), "Tablo adı");
        String targetMetric = requireName(init.targetMetric(), "Sütun adı");
        // Her protokolde girdi, kurumun bu veri setinde yayınladığı veridir (değişmiş ya da eskimiş yayın reddedilir)
        Map<String, BigInteger> current = data.currentValues(datasetName, targetMetric, spec);
        List<String> columns = new ArrayList<>(current.keySet());
        var openings = publication.requirePublished(institutionId, datasetName, current,
                CoordinatorManifests.commitmentsOf(job.commitments(), n, partyId, columns));
        boolean shamir = "malicious-shamir".equals(protocol);
        List<BigInteger> salts = shamir ? columns.stream().map(c -> openings.get(c).salt()).toList() : List.of();
        List<List<String>> commitments = shamir ? SignedStatements.parseCommitments(job.commitments(), n, columns.size()) : List.of();
        String inputCheck = shamir ? SignedStatements.inputCheck(job.commitments()) : "";
        var proof = prover.generateZkpProof(new AgentZkpProofRequest(jobId, init.nonce(), init.requestedPredicates(), init.schemaName(),
                datasetName), institutionId);

        String certPem = engine.prepare(new MpcEngine.Prepare(jobId, partyId, n, protocol, MpcEngine.Query.of(spec), shamir, job.deadline()),
                timeLeft(job.deadline(), jobId));
        long now = Instant.now().getEpochSecond();
        sessions.values().removeIf(s -> s.deadline() < now);
        sessions.put(jobId, new Session(current.get(targetMetric), spec.isRatio() ? current.get(spec.denominator()) : BigInteger.ZERO,
                newMask(protocol), protocol, partyId, n, init.threshold(), hosts, certPem, job.deadline(), datasetName, targetMetric,
                spec, salts, commitments, inputCheck));
        // Hazırlık sürerken iptal gelmiş olabilir: oturum ve motordaki iş bırakılmaz
        if (isAborted(jobId)) {
            sessions.remove(jobId);
            engine.abort(jobId);
            throw aborted(jobId);
        }
        return new AgentEnginePrepareResponse(institutionId, partyId, proof, certPem, "PREPARED_FOR_MP_SPDZ");
    }

    /** Çalıştırma: imzalı çalışma bildirimiyle, hazırlıktaki oturumdan; maske tüketici anahtarına şifrelenir, sonuç imzalanır. */
    public AgentEngineRunResponse run(AgentEngineRunRequest request) {
        if (request == null || request.jobId() == null || request.jobId().isBlank()) {
            throw new IllegalArgumentException("JobId boş olamaz!");
        }
        String jobId = request.jobId().trim();
        String consumerKey = requireName(request.consumerPublicKey(), "Tüketici açık anahtarı");
        if (isAborted(jobId)) {
            throw aborted(jobId);
        }
        Session session = sessions.remove(jobId);
        if (session == null) {
            throw new IllegalStateException("Bu iş için hazırlık yok veya iş zaten çalıştırıldı: " + jobId);
        }
        Map<Integer, String> certs = request.certs() != null ? request.certs() : Collections.emptyMap();
        if (!session.certPem().equals(certs.get(session.partyId()))) {
            throw CoordinatorManifests.forbidden("Bu kurumun iş sertifikası değiştirilmiş.");
        }
        manifests.verifyRun(request, jobId, session.protocol(), session.reconstructionThreshold());

        String masked = engine.run(new MpcEngine.Run(jobId, session.partyId(), session.parties(), session.reconstructionThreshold(),
                session.protocol(), MpcEngine.Query.of(session.spec()), session.input(), session.denominator(), !session.inputCheck().isEmpty(),
                session.salts(), session.commitments(), session.mask(), session.hosts(), certs, request.basePort(), session.deadline()),
                timeLeft(session.deadline(), jobId));
        String encrypted = crypto.encryptWithRsaOaep(consumerKey, session.partyId() + ":" + session.mask());
        log.info("[MpcPartySession - {}] MP-SPDZ işi {} tamamlandı (Protokol: {}, Taraf: {}/{}).",
                institutionId, jobId, session.protocol(), session.partyId(), session.parties());
        return new AgentEngineRunResponse(institutionId, session.partyId(), masked,
                new EncryptedConsumerValue(session.partyId(), encrypted, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
                "MP_SPDZ_PARTY_COMPLETED",
                attestor.attest(jobId, session.partyId(), session.parties(), session.reconstructionThreshold(), session.protocol(),
                        session.datasetName(), session.targetMetric(), session.spec(), consumerKey, encrypted, masked, session.inputCheck()));
    }

    /**
     * Koordinatörün imzalı iptali: oturum silinir, motor işin sürecini öldürür ve anahtarlarını siler; iş geçerlilik sonuna kadar
     * hatırlanır. Bilinmeyen veya bitmiş iş için de başarılı döner (tekrarlanabilir).
     */
    public Map<String, Object> abort(AgentEngineAbortRequest request) {
        String jobId = requireName(request == null ? null : request.jobId(), "JobId");
        long validUntil = manifests.verifyAbort(jobId, request.abortManifest(), request.abortManifestSignature());
        abortedJobs.put(jobId, validUntil);
        boolean hadSession = sessions.remove(jobId) != null;
        boolean engineCleaned = engine.abort(jobId);
        if (!engineCleaned) {
            log.warn("[MpcPartySession - {}] Motor iş {} iptalini onaylamadı.", institutionId, jobId);
        }
        log.info("[MpcPartySession - {}] İş {} iptal edildi (oturum: {}, motor: {}).", institutionId, jobId, hadSession, engineCleaned);
        return Map.of("jobId", jobId, "status", "ABORTED", "sessionRemoved", hadSession, "engineCleaned", engineCleaned);
    }

    private boolean isAborted(String jobId) {
        long now = Instant.now().getEpochSecond();
        abortedJobs.values().removeIf(until -> until < now);
        return abortedJobs.containsKey(jobId);
    }

    private static ResponseStatusException aborted(String jobId) {
        return new ResponseStatusException(HttpStatus.CONFLICT, "İş " + jobId + " iptal edildi; sonuç üretilmedi.");
    }

    /** Süre sınırına kalan süre; dolduysa iş reddedilir. */
    private static Duration timeLeft(long deadline, String jobId) {
        long left = deadline - Instant.now().getEpochSecond();
        if (left <= 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "İş " + jobId + " süre sınırını aştı; sonuç üretilmedi.");
        }
        return Duration.ofSeconds(left);
    }

    private static List<String> hosts(AgentEngineInit init, int n) {
        List<String> hosts = new ArrayList<>();
        for (int x = 1; x <= n; x++) {
            String url = init.peerEndpoints().get(x);
            if (url == null || url.isBlank()) {
                throw new IllegalArgumentException("Party " + x + " için adres (peerEndpoints) verilmedi.");
            }
            String host = java.net.URI.create(url.replaceAll("/+$", "")).getHost();
            if (host == null) {
                throw new IllegalArgumentException("Party " + x + " adresi çözümlenemedi: " + url);
            }
            hosts.add(host);
        }
        return hosts;
    }

    /** Sonucun alanından (halka 128, alan 255 bit) belirgin biçimde uzun maske: sonuç + maske, sonuç hakkında bilgi vermez. */
    private static BigInteger newMask(String protocol) {
        return new BigInteger("semi2k".equals(protocol) ? 186 : 310, RANDOM);
    }

    static String requireName(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(label + " zorunludur.");
        }
        return value.trim();
    }
}
