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
 * eski veri; değiştirilmiş sertifika veya çalışma bildirimi; hazırlık sırasında ve sonrasında gelen iptal.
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
        };
        AgentCryptoService crypto = new AgentCryptoService() {
            @Override
            public String encryptWithRsaOaep(String publicKeyStr, String plaintext) {
                return "encrypted-mask";
            }
        };
        ResultAttestor attestor = new ResultAttestor(null, INSTITUTION) {
            @Override
            public AgentAttestation attest(String jobId, int partyId, int parties, int reconstructionThreshold, String protocol,
                                           String datasetName, String targetMetric, QuerySpec spec, String consumerKey, String encrypted,
                                           String masked, String inputCheck) {
                return new AgentAttestation("payload", "signature");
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

    /** Bu kurum 1. taraftır; diğer tarafların taahhütleri yer tutucudur. */
    private AgentEnginePrepareRequest prepareRequest(String jobId, int n, int t, String protocol) throws Exception {
        long deadline = Instant.now().getEpochSecond() + 120;
        StringBuilder peerField = new StringBuilder();
        StringBuilder commitmentField = new StringBuilder();
        for (int x = 1; x <= n; x++) {
            String sep = x > 1 ? "," : "";
            peerField.append(sep).append(x).append("=http://kurum").append(x).append(":8083");
            commitmentField.append(sep).append(x).append("=").append(x == 1 ? commitment : "900" + x);
        }
        String manifest = "job1|" + jobId + "|" + t + "|" + n + "|" + deadline + "|" + peerField + "|" + commitmentField;
        AgentEngineInit init = new AgentEngineInit(jobId, 1, t, n, METRIC, TABLE, List.of(), "nonce", "schema", peers(n),
                manifest, sign(manifest), "SUM", null, "VALUE", null, null, "", QuerySemantics.VERSION);
        return new AgentEnginePrepareRequest(init, protocol);
    }

    private AgentEngineRunRequest runRequest(String jobId, String protocol, int t, Map<Integer, String> certs, int signedPort)
            throws Exception {
        String manifest = SignedStatements.run(jobId, protocol, t, signedPort, CONSUMER_KEY, certs);
        return new AgentEngineRunRequest(jobId, 14000, certs, CONSUMER_KEY, manifest, sign(manifest));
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
        AgentEnginePrepareResponse prepared = session.prepare(prepareRequest("q-1", 3, 2, "malicious-shamir"));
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

        // Oturum bir kez çalıştırılır
        assertThrows(IllegalStateException.class, () -> session.run(runRequest("q-1", "malicious-shamir", 2, certs(3), 14000)));
        assertEquals(1, engine.runs.size());
    }

    @Test
    void semi2kRunsWithoutInputCheck() throws Exception {
        session.prepare(prepareRequest("q-2", 2, 2, "semi2k"));
        assertFalse(engine.prepares.get(0).inputCheck());
        session.run(runRequest("q-2", "semi2k", 2, certs(2), 14000));
        MpcEngine.Run r = engine.runs.get(0);
        assertFalse(r.inputCheck());
        assertEquals(List.of(), r.salts());
        assertEquals(List.of(), r.commitments());
        assertEquals(BigInteger.valueOf(100), r.input());
    }

    @Test
    void dataChangedSincePublishingIsRefusedBeforeTheEngineIsCalled() throws Exception {
        data.values.put(TABLE + "/" + METRIC, BigInteger.valueOf(101));
        var refused = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> session.prepare(prepareRequest("q-3", 3, 2, "malicious-shamir")));
        assertEquals(PublicationService.Verdict.CHANGED, refused.verdict());
        assertTrue(engine.prepares.isEmpty());
    }

    @Test
    void tamperedCertificateOrRunManifestIsRefused() throws Exception {
        session.prepare(prepareRequest("q-4", 3, 2, "malicious-shamir"));
        Map<Integer, String> swapped = certs(3);
        swapped.put(1, "CERT-saldirgan");
        assertEquals(403, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-4", "malicious-shamir", 2, swapped, 14000)))));

        session.prepare(prepareRequest("q-5", 3, 2, "malicious-shamir"));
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
                () -> session.prepare(prepareRequest("q-6", 3, 2, "malicious-shamir")))));
        assertEquals(List.of("q-6", "q-6"), engine.aborts, "iptal ve hazırlık sonu motordaki işi ayrı ayrı bırakır");
        assertEquals(409, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-6", "malicious-shamir", 2, certs(3), 14000)))));
        assertTrue(engine.runs.isEmpty());
    }

    @Test
    void runAfterAbortIsRefusedAndRunWithoutPrepareFails() throws Exception {
        session.prepare(prepareRequest("q-7", 3, 2, "malicious-shamir"));
        String abort = "abort1|q-7|" + (Instant.now().getEpochSecond() + 120);
        Map<String, Object> aborted = session.abort(new AgentEngineAbortRequest("q-7", abort, sign(abort)));
        assertEquals(true, aborted.get("sessionRemoved"));
        assertEquals(409, status(assertThrows(ResponseStatusException.class,
                () -> session.run(runRequest("q-7", "malicious-shamir", 2, certs(3), 14000)))));

        assertThrows(IllegalStateException.class, () -> session.run(runRequest("q-8", "malicious-shamir", 2, certs(3), 14000)));
        assertTrue(engine.runs.isEmpty());
    }
}
