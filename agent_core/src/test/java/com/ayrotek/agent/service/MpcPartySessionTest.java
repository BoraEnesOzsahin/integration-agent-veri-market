package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Kurumun MPC tarafı, motor olmadan: hazırlık ve çalıştırmada motora giden girdi, tuz ve taahhütler; motordan önce reddedilen
 * eski veri ve sorgu anlamıyla uyuşmayan plan; değiştirilmiş sertifika veya çalışma bildirimi; imzalanan plan özeti; hazırlık
 * sırasında ve sonrasında gelen iptal.
 */
class MpcPartySessionTest {

    private static final String INSTITUTION = "Kurum_Test";
    private static final String TABLE = "t";
    private static final String METRIC = "m";
    private static final String CONSUMER_KEY = "tuketici-anahtari";

    /** Bellek içi motor: çağrıları kaydeder; hazırlık sırasında bir eylem çalıştırılabilir. */
    static final class FakeEngine implements MpcEngine {
        final List<Prepare> prepares = new ArrayList<>();
        final List<Run> runs = new ArrayList<>();
        final List<String> aborts = new ArrayList<>();
        Consumer<Prepare> duringPrepare = p -> {};

        @Override
        public String prepare(Prepare request, Duration timeout) {
            prepares.add(request);
            duringPrepare.accept(request);
            return "CERT-" + request.partyId();
        }

        @Override
        public String run(Run request, Duration timeout) {
            runs.add(request);
            return "masked-result";
        }

        @Override
        public boolean abort(String jobId) {
            aborts.add(jobId);
            return true;
        }
    }

    /** Bellek içi kurum verisi. */
    static final class FakeData implements InstitutionData {
        final Map<String, BigInteger> values = new HashMap<>();

        @Override
        public void requireConnected() {}

        @Override
        public BigInteger value(String tableName, String column) {
            return values.get(tableName + "/" + column);
        }
    }

    /** Bellek içi taahhüt deposu; iş bildirimi ondalık taahhüt istediği için taahhütler ondalıktır. */
    static final class DecimalStore implements CommitmentStore {
        final Map<String, Opening> openings = new HashMap<>();
        int commits;

        @Override
        public java.util.Optional<Opening> opening(String institutionId, String tableName, String metric) {
            return java.util.Optional.ofNullable(openings.get(institutionId + "/" + tableName + "/" + metric));
        }

        @Override
        public String commit(String institutionId, String tableName, String metric, BigInteger value) {
            commits++;
            String commitment = String.valueOf(7000 + commits);
            openings.put(institutionId + "/" + tableName + "/" + metric, new Opening(value, BigInteger.valueOf(1000 + commits), commitment));
            return commitment;
        }
    }

    private KeyPair coordinator;
    private FakeEngine engine;
    private FakeData data;
    private DecimalStore store;
    private MpcPartySession session;
    private String commitment;
    private final List<String> attested = new ArrayList<>();
    /** Tüketici anahtarına şifrelenen düz metinler ("taraf:maske") ve koşul kanıtı çağrıları. */
    private final List<String> sealedForConsumer = new ArrayList<>();
    private final List<String> proofRequests = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        coordinator = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        engine = new FakeEngine();
        data = new FakeData();
        data.values.put(TABLE + "/" + METRIC, BigInteger.valueOf(100));
        store = new DecimalStore();
        PublicationService publication = new PublicationService(store);
        commitment = publication.publish(INSTITUTION, TABLE, Map.of(METRIC, BigInteger.valueOf(100))).get(METRIC);

        AgentZkpProverService prover = new AgentZkpProverService() {
            @Override
            public AgentZkpProofResponse generateZkpProof(AgentZkpProofRequest request, String institutionId) {
                return null;
            }

            @Override
            public Map<String, Object> provePredicate(String institutionId, String tableName, String metric, String commitment,
                                                      String comparator, BigInteger limit, String nonce) {
                proofRequests.add(String.join("|", tableName, metric, commitment, comparator, limit.toString(), nonce));
                return Map.of("proof", "plonk");
            }
        };
        AgentCryptoService crypto = new AgentCryptoService() {
            @Override
            public String encryptWithRsaOaep(String publicKeyStr, String plaintext) {
                sealedForConsumer.add(plaintext);
                return "encrypted-mask";
            }

            @Override
            public ConsumerSealed sealForConsumer(String publicKeyStr, String plaintext) {
                return new ConsumerSealed("wrapped", "iv", plaintext);
            }
        };
        ResultAttestor attestor = new ResultAttestor(null, INSTITUTION) {
            @Override
            public AgentAttestation attest(String jobId, int partyId, QueryPlan plan, String consumerKey, String encrypted, String masked,
                                           String inputCheck) {
                String payload = SignedStatements.attestation(INSTITUTION, jobId, partyId, plan.planHash(), consumerKey, encrypted,
                        masked, inputCheck);
                attested.add(payload);
                return new AgentAttestation(payload, "signature");
            }

            @Override
            public String signProofPackage(String jobId, String proofPackage) {
                return "proof-signature";
            }
        };

        session = new MpcPartySession(engine,
                new CoordinatorManifests(HexFormat.of().formatHex(coordinator.getPublic().getEncoded())),
                publication, data, prover, crypto, attestor, INSTITUTION);
    }

    private String sign(String payload) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(coordinator.getPrivate());
        s.update(payload.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(s.sign());
    }

    private static Map<Integer, String> peers(int n) {
        Map<Integer, String> peers = new LinkedHashMap<>();
        for (int x = 1; x <= n; x++) {
            peers.put(x, "http://kurum" + x + ":8083");
        }
        return peers;
    }

    /** Query-to-Crypto'nun n kurum için derleyeceği SUM planı. */
    private static String plan(int n) {
        return plan(QuerySemantics.protocol(n), n, QuerySemantics.reconstructionThreshold(n), n >= 3);
    }

    private static String plan(String protocol, int n, int t, boolean inputCheck) {
        return String.join("|", "plan1", QuerySemantics.VERSION, protocol, String.valueOf(n), String.valueOf(t), inputCheck ? "1" : "0",
                TABLE, METRIC, "", "SUM", "VALUE", "", "", "");
    }

    private AgentEnginePrepareRequest prepareRequest(String jobId, int n, int t) throws Exception {
        return prepareRequest(jobId, n, t, plan(n));
    }

    /** Bu kurum 1. taraftır; diğer tarafların taahhütleri yer tutucudur. t: koordinatörün iş bildirimine yazdığı eşik. */
    private AgentEnginePrepareRequest prepareRequest(String jobId, int n, int t, String plan) throws Exception {
        long deadline = Instant.now().getEpochSecond() + 120;
        StringBuilder peerField = new StringBuilder();
        StringBuilder commitmentField = new StringBuilder();
        for (int x = 1; x <= n; x++) {
            String sep = x > 1 ? "," : "";
            peerField.append(sep).append(x).append("=http://kurum").append(x).append(":8083");
            commitmentField.append(sep).append(x).append("=").append(x == 1 ? commitment : "900" + x);
        }
        String manifest = "job1|" + jobId + "|" + t + "|" + n + "|" + deadline + "|" + peerField + "|" + commitmentField;
        AgentEngineInit init = new AgentEngineInit(jobId, 1, List.of(), "nonce", "schema", peers(n), manifest, sign(manifest), plan);
        return new AgentEnginePrepareRequest(init);
    }

    private AgentEngineRunRequest runRequest(String jobId, String protocol, int t, Map<Integer, String> certs, int signedPort)
            throws Exception {
        return runRequest(jobId, protocol, t, certs, signedPort, 14000, null);
    }

    private AgentEngineRunRequest runRequest(String jobId, String protocol, int t, Map<Integer, String> certs, int signedPort, int port,
                                             String proofNonce) throws Exception {
        String manifest = SignedStatements.run(jobId, protocol, t, signedPort, CONSUMER_KEY, certs);
        return new AgentEngineRunRequest(jobId, port, certs, CONSUMER_KEY, manifest, sign(manifest), proofNonce);
    }

    /** Tüketicinin yaptığı: (açılan − maske) mod 2^128. */
    private BigInteger openLocal(AgentEngineRunResponse result) {
        BigInteger mask = new BigInteger(sealedForConsumer.get(sealedForConsumer.size() - 1).split(":")[1]);
        return new BigInteger(result.maskedResult()).subtract(mask).mod(BigInteger.ONE.shiftLeft(128));
    }

    private static Map<Integer, String> certs(int n) {
        Map<Integer, String> certs = new LinkedHashMap<>();
        for (int x = 1; x <= n; x++) {
            certs.put(x, "CERT-" + x);
        }
        return certs;
    }

    private static int status(Throwable e) {
        return assertInstanceOf(ResponseStatusException.class, e).getStatusCode().value();
    }

    @Test
    void shamirPreparesAndRunsWithThePublishedInputSaltAndCommitments() throws Exception {
        AgentEnginePrepareResponse prepared = session.prepare(prepareRequest("q-1", 3, 2));
        assertEquals("CERT-1", prepared.certPem());
        MpcEngine.Prepare p = engine.prepares.get(0);
        assertEquals(1, p.partyId());
        assertEquals(3, p.parties());
        assertTrue(p.inputCheck(), "Shamir'de devre girdiyi yayınlanmış taahhütle doğrular");

        AgentEngineRunResponse result = session.run(runRequest("q-1", "malicious-shamir", 2, certs(3), 14000));
        assertEquals("masked-result", result.maskedResult());
        MpcEngine.Run r = engine.runs.get(0);
        assertEquals(BigInteger.valueOf(100), r.input());
        assertEquals(List.of(store.opening(INSTITUTION, TABLE, METRIC).orElseThrow().salt()), r.salts());
        assertEquals(List.of(List.of(commitment), List.of("9002"), List.of("9003")), r.commitments());
        assertEquals(List.of("kurum1", "kurum2", "kurum3"), r.hosts());
        assertEquals(14000, r.basePort());
        assertTrue(r.inputCheck());

        // Kurum, kendi doğruladığı planın özetini imzalar
        assertEquals(List.of(SignedStatements.attestation(INSTITUTION, "q-1", 1, SignedStatements.sha256Hex(plan(3)), CONSUMER_KEY,
                "encrypted-mask", "masked-result", SignedStatements.inputCheck("1=" + commitment + ",2=9002,3=9003"))), attested);

        // Oturum bir kez çalıştırılır
        assertThrows(IllegalStateException.class, () -> session.run(runRequest("q-1", "malicious-shamir", 2, certs(3), 14000)));
        assertEquals(1, engine.runs.size());
    }

    /** Tek kurum aynı akıştan geçer: aynı bildirimler, aynı plan denetimi, MP-SPDZ yerine yerel motor; cevap maskeli açılır. */
    @Test
    void oneInstitutionRunsThroughTheSameFlowWithTheLocalEngine() throws Exception {
        String threshold = localThresholdPlan(">=", "100");
        AgentEnginePrepareResponse prepared = session.prepare(prepareRequest("q-20", 1, 1, threshold));
        assertEquals("", prepared.certPem());
        AgentEngineRunResponse result = session.run(runRequest("q-20", "", 1, Map.of(1, ""), 0, 0, null));
        assertTrue(engine.prepares.isEmpty() && engine.runs.isEmpty(), "tek kurumda MP-SPDZ motoru çağrılmaz");
        assertEquals(BigInteger.ONE, openLocal(result), "100 >= 100");
        assertNull(result.predicateProof(), "nonce yoksa koşul kanıtı yok");
        assertEquals(List.of(SignedStatements.attestation(INSTITUTION, "q-20", 1, SignedStatements.sha256Hex(threshold), CONSUMER_KEY,
                "encrypted-mask", result.maskedResult(), "")), attested);
        // Aynı imzalı iş ikinci kez hazırlanıp çalıştırılamaz
        assertEquals(403, status(assertThrows(ResponseStatusException.class,
                () -> session.prepare(prepareRequest("q-20", 1, 1, threshold)))));
    }

    /** Tek kurumda değer, kurumun ham verisidir: kurum değer planını kabul etmez, motor hiç çağrılmaz, hiçbir şey imzalanmaz. */
    @Test
    void oneInstitutionNeverReleasesItsValue() throws Exception {
        assertEquals(400, status(assertThrows(ResponseStatusException.class, () -> session.prepare(prepareRequest("q-23", 1, 1)))));
        String ratio = String.join("|", "plan1", QuerySemantics.VERSION, "LOCAL_SINGLE_NODE", "1", "1", "0", TABLE, METRIC, "gelir",
                "RATIO", "VALUE", "", "", "");
        assertEquals(400, status(assertThrows(ResponseStatusException.class, () -> session.prepare(prepareRequest("q-24", 1, 1, ratio)))));
        assertTrue(engine.prepares.isEmpty() && engine.runs.isEmpty() && attested.isEmpty());
    }

    private static String localThresholdPlan(String comparator, String value) {
        return String.join("|", "plan1", QuerySemantics.VERSION, "LOCAL_SINGLE_NODE", "1", "1", "0", TABLE, METRIC, "", "SUM",
                "THRESHOLD", comparator, value, value);
    }

    /** Tek kurumlu eşik sorgusu: cevap maskeli açılır, koşul kanıtı yayınlanmış taahhüde ve tüketicinin nonce'una bağlanır. */
    @Test
    void oneInstitutionThresholdQueryCarriesThePredicateProof() throws Exception {
        String threshold = localThresholdPlan(">", "150");
        session.prepare(prepareRequest("q-21", 1, 1, threshold));
        AgentEngineRunResponse result = session.run(runRequest("q-21", "", 1, Map.of(1, ""), 0, 0, "123456"));
        assertEquals(BigInteger.ZERO, openLocal(result), "100 > 150 değil");
        assertNotNull(result.predicateProof());
        assertEquals("proof-signature", result.predicateProof().signature());
        // Cevap hayır: kanıtlanan koşul tersidir (<=)
        assertEquals(List.of(String.join("|", TABLE, METRIC, commitment, "<=", "150", "123456")), proofRequests);
        assertTrue(result.predicateProof().ciphertext().contains("\"status\":\"PROVEN\""));

        // Nonce yoksa kanıt üretilmez
        session.prepare(prepareRequest("q-22", 1, 1, threshold));
        assertNull(session.run(runRequest("q-22", "", 1, Map.of(1, ""), 0, 0, null)).predicateProof());
    }

    @Test
    void semi2kRunsWithoutInputCheck() throws Exception {
        session.prepare(prepareRequest("q-2", 2, 2));
        assertFalse(engine.prepares.get(0).inputCheck());
        session.run(runRequest("q-2", "semi2k", 2, certs(2), 14000));
        MpcEngine.Run r = engine.runs.get(0);
        assertFalse(r.inputCheck());
        assertEquals(List.of(), r.salts());
        assertEquals(List.of(), r.commitments());
        assertEquals(BigInteger.valueOf(100), r.input());
    }

    /** Koordinatör daha düşük bir eşik ya da başka bir protokol seçemez: kurum planı sorgu anlamından yeniden türetir. */
    @Test
    void planThatDoesNotFollowTheQuerySemanticsIsRefusedBeforeTheEngineIsCalled() throws Exception {
        // 5 kurumda sorgu anlamı t=3 der; eşik 1'e indirilmiş plan
        assertEquals(400, status(assertThrows(ResponseStatusException.class,
                () -> session.prepare(prepareRequest("q-10", 5, 1, plan("MPC_SHAMIR", 5, 1, true))))));
        // 3 kurum için halka protokolü
        assertEquals(400, status(assertThrows(ResponseStatusException.class,
                () -> session.prepare(prepareRequest("q-11", 3, 3, plan("MPC_SEMI2K", 3, 3, false))))));
        // Girdi kontrolü kapatılmış Shamir planı
        assertEquals(400, status(assertThrows(ResponseStatusException.class,
                () -> session.prepare(prepareRequest("q-12", 3, 2, plan("MPC_SHAMIR", 3, 2, false))))));
        // Başka sayıda kurum için derlenmiş plan
        assertEquals(400, status(assertThrows(ResponseStatusException.class, () -> session.prepare(prepareRequest("q-13", 3, 2, plan(4))))));
        // Plan doğru, ama koordinatör iş bildirimine başka bir eşik yazmış
        assertEquals(403, status(assertThrows(ResponseStatusException.class, () -> session.prepare(prepareRequest("q-14", 5, 2, plan(5))))));
        assertTrue(engine.prepares.isEmpty());
    }

    @Test
    void dataChangedSincePublishingIsRefusedBeforeTheEngineIsCalled() throws Exception {
        data.values.put(TABLE + "/" + METRIC, BigInteger.valueOf(101));
        var refused = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> session.prepare(prepareRequest("q-3", 3, 2)));
        assertEquals(PublicationService.Verdict.CHANGED, refused.verdict());
        assertTrue(engine.prepares.isEmpty());
    }

    @Test
    void tamperedCertificateOrRunManifestIsRefused() throws Exception {
        session.prepare(prepareRequest("q-4", 3, 2));
        Map<Integer, String> swapped = certs(3);
        swapped.put(1, "CERT-saldirgan");
        assertEquals(403, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-4", "malicious-shamir", 2, swapped, 14000)))));

        session.prepare(prepareRequest("q-5", 3, 2));
        // Koordinatör başka bir portu imzalamış: istekteki port imzalı bildirimle uyuşmaz
        assertEquals(403, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-5", "malicious-shamir", 2, certs(3), 15000)))));
        assertTrue(engine.runs.isEmpty());
    }

    @Test
    void abortArrivingDuringPrepareDropsTheSessionAndTheEngineJob() throws Exception {
        long until = Instant.now().getEpochSecond() + 120;
        String abort = "abort1|q-6|" + until;
        String signature = sign(abort);
        engine.duringPrepare = p -> session.abort(new AgentEngineAbortRequest("q-6", abort, signature));

        assertEquals(409, status(assertThrows(ResponseStatusException.class,
                () -> session.prepare(prepareRequest("q-6", 3, 2)))));
        assertEquals(List.of("q-6", "q-6"), engine.aborts, "iptal ve hazırlık sonu motordaki işi ayrı ayrı bırakır");
        assertEquals(409, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-6", "malicious-shamir", 2, certs(3), 14000)))));
        assertTrue(engine.runs.isEmpty());
    }

    @Test
    void runAfterAbortIsRefusedAndRunWithoutPrepareFails() throws Exception {
        session.prepare(prepareRequest("q-7", 3, 2));
        String abort = "abort1|q-7|" + (Instant.now().getEpochSecond() + 120);
        Map<String, Object> aborted = session.abort(new AgentEngineAbortRequest("q-7", abort, sign(abort)));
        assertEquals(true, aborted.get("sessionRemoved"));
        assertEquals(409, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-7", "malicious-shamir", 2, certs(3), 14000)))));

        assertThrows(IllegalStateException.class, () -> session.run(runRequest("q-8", "malicious-shamir", 2, certs(3), 14000)));
        assertTrue(engine.runs.isEmpty());
    }
}
