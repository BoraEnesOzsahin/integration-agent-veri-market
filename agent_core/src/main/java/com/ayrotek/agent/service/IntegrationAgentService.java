package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Kurum ajanının giriş noktası. Tek kurumlu sorguyu burada hesaplar; çok kurumlu sorgudaki MPC tarafı {@link MpcPartySession}'dadır.
 * Girdi yalnızca kurumun kendi veritabanından gelir ve her istek koordinatör imzasıyla ({@link CoordinatorManifests}) doğrulanır.
 */
@Service
public class IntegrationAgentService {

    @Value("${agent.institution-id}")
    private String institutionId;

    @Value("${agent.institution-name}")
    private String institutionName;

    @Value("${server.port:8083}")
    private int serverPort = 8083;

    private final ObjectMapper json = new ObjectMapper();
    private final AgentCryptoService cryptoService;
    private final AgentZkpProverService zkpProverService;
    private final AgentChamberVcService chamberVcService;
    private final PublicationService publicationService;
    private final CoordinatorManifests manifests;
    private final InstitutionData data;
    private final ResultAttestor attestor;
    private final MpcPartySession mpc;
    private final ExposurePolicyService exposurePolicy;

    public IntegrationAgentService(AgentCryptoService cryptoService, AgentZkpProverService zkpProverService,
                                   AgentChamberVcService chamberVcService, PublicationService publicationService,
                                   CoordinatorManifests manifests, InstitutionData data, ResultAttestor attestor, MpcPartySession mpc,
                                   ExposurePolicyService exposurePolicy) {
        this.exposurePolicy = exposurePolicy;
        this.cryptoService = cryptoService;
        this.zkpProverService = zkpProverService;
        this.chamberVcService = chamberVcService;
        this.publicationService = publicationService;
        this.manifests = manifests;
        this.data = data;
        this.attestor = attestor;
        this.mpc = mpc;
    }

    public String getInstitutionId() {
        return institutionId;
    }

    public String getInstitutionName() {
        return institutionName;
    }

    public int getServerPort() {
        return serverPort;
    }

    public boolean isAnonCredsEngineAvailable() {
        return zkpProverService.isAnonCredsEngineAvailable();
    }

    public AgentEnginePrepareResponse enginePrepare(AgentEnginePrepareRequest request) {
        return mpc.prepare(request);
    }

    public AgentEngineRunResponse engineRun(AgentEngineRunRequest request) {
        return mpc.run(request);
    }

    public Map<String, Object> engineAbort(AgentEngineAbortRequest request) {
        return mpc.abort(request);
    }

    public Map<String, String> getAttestationKey() {
        return attestor.attestationKey();
    }

    /**
     * Kurumun yöneticisinin koordinatöre bildirdiği kimlik: sonuçları imzalayan anahtar ve kurumun eşlediği veri seti anahtarları.
     * Yönetici kendi anahtarını bununla karşılaştırır, paylaşım dosyasını ise yalnızca ajan okur. Gerçek tablo adları burada yoktur.
     */
    public AgentNodeIdentity nodeIdentity() {
        return new AgentNodeIdentity(institutionId, attestor.attestationKey().get("publicKeyHex"),
                new ArrayList<>(new java.util.TreeSet<>(exposurePolicy.current().datasets().keySet())));
    }

    public Map<String, Object> mintChamberVc(String chamberId, String category, String tableName) {
        return chamberVcService.mintChamberVc(chamberId, category, tableName, institutionId, institutionName, serverPort);
    }

    /** Tek kurumda MPC yoktur: sonuç kurumda, yalnızca yayınlanmış veriden hesaplanır ve tüketici anahtarına şifrelenir. */
    public AgentPipelineResponse executePipeline(AgentPipelineRequest request) {
        String jobId = MpcPartySession.requireName(request.jobId(), "JobId");
        String consumerKey = MpcPartySession.requireName(request.consumerPublicKey(), "Tüketici açık anahtarı");
        String datasetName = MpcPartySession.requireName(request.datasetName(), "Tablo adı");
        String metric = MpcPartySession.requireName(request.targetMetric(), "Sütun adı");
        QuerySpec spec = QuerySpec.of(request.operation(), request.denominatorMetric(), request.outputMode(), request.comparator(), request.thresholdValue());
        String publishedField = manifests.verifyPipeline(request, jobId, consumerKey, datasetName, metric, spec);
        spec.requirePlan(request.compareValue(), request.semanticsVersion());
        data.requireConnected();

        Map<String, BigInteger> current = data.currentValues(datasetName, metric, spec);
        var openings = publicationService.requirePublished(institutionId, datasetName, current,
                CoordinatorManifests.commitmentsOf(publishedField, 1, 1, new ArrayList<>(current.keySet())));
        BigInteger value = current.get(metric);
        var zkpProof = zkpProverService.generateZkpProof(new AgentZkpProofRequest(jobId, request.nonce(), request.requestedPredicates(),
                request.schemaName(), datasetName), institutionId);

        int partyId = 1;
        String encrypted = cryptoService.encryptWithRsaOaep(consumerKey, partyId + ":" + spec.localResult(
                value, spec.isRatio() ? current.get(spec.denominator()) : BigInteger.ONE));
        // Oranda sonuç taahhüt edilen değer değildir: bu kanıt yalnızca sütun değeri için çalışır
        AgentPredicateProof predicateProof = spec.isThreshold() && !spec.isRatio() && request.proofNonce() != null && request.proofNonce().matches("\\d{1,24}")
                ? buildPredicateProof(jobId, consumerKey, datasetName, metric, spec, value, request.proofNonce(), openings.get(metric).commitment())
                : null;
        return new AgentPipelineResponse(institutionId, jobId, zkpProof,
                new EncryptedConsumerValue(partyId, encrypted, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"),
                "ON_PREMISE_PIPELINE_EXECUTED_SUCCESSFULLY", Instant.now().toString(),
                attestor.attest(jobId, partyId, 1, 1, "LOCAL_SINGLE_NODE", datasetName, metric, spec, consumerKey, encrypted, null, ""),
                predicateProof);
    }

    /**
     * Tek kurumlu eşik sorgusu: cevap ne ise o koşul kanıtlanır (hayır ise koşulun tersi), değer açılmaz. Paket tüketici anahtarına
     * şifrelenir; doğrulama tarayıcıda yapılır. Kurum imzası paketi kuruma ve işe bağlar.
     */
    private AgentPredicateProof buildPredicateProof(String jobId, String consumerKey, String datasetName, String metric, QuerySpec spec,
                                                    BigInteger value, String nonce, String commitment) {
        Map<String, Object> pack = new LinkedHashMap<>();
        BigInteger limit = new BigInteger(spec.threshold());
        if (!AgentZkpProverService.isProvable(value) || !AgentZkpProverService.isProvable(limit)) {
            pack.put("status", "NOT_AVAILABLE");
            pack.put("reason", "Değer kanıtlanabilir aralığın dışında.");
        } else {
            boolean satisfied = spec.localResult(value, BigInteger.ONE).equals(BigInteger.ONE);
            String proved = satisfied ? spec.comparator() : switch (spec.comparator()) {
                case ">" -> "<=";
                case ">=" -> "<";
                case "<" -> ">=";
                default -> ">";
            };
            pack.put("status", "PROVEN");
            pack.put("comparator", proved);
            pack.putAll(zkpProverService.provePredicate(institutionId, datasetName, metric, commitment, proved, limit, nonce));
        }
        String plain;
        try {
            plain = json.writeValueAsString(pack);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("Kanıt paketi hazırlanamadı.", e);
        }
        var sealed = cryptoService.sealForConsumer(consumerKey, plain);
        return new AgentPredicateProof(sealed.wrappedKey(), sealed.iv(), sealed.ciphertext(), attestor.signProofPackage(jobId, plain));
    }
}
