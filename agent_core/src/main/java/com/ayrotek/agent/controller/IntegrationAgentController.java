package com.ayrotek.agent.controller;

import com.ayrotek.agent.service.AgentActivityLog;
import com.ayrotek.agent.service.IntegrationAgentService;
import com.ayrotek.agent.service.SignedStatements;
import com.fasterxml.jackson.annotation.JsonProperty;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Kurum İçi Entegrasyon Ajanı REST Uç Noktaları. İstek ve yanıt modelleri bu dosyadadır.
 */
@RestController
@RequestMapping("/api/v1/agent")
public class IntegrationAgentController {

    private final IntegrationAgentService agentService;
    private final AgentActivityLog activity;

    public IntegrationAgentController(IntegrationAgentService agentService, AgentActivityLog activity) {
        this.agentService = agentService;
        this.activity = activity;
    }

    /** İsteği çalıştırır ve sonucunu yerel paneldeki kayda yazar. */
    private <T> T logged(String kind, String jobId, String table, String column, String operation, java.util.function.Supplier<T> call) {
        try {
            T result = call.get();
            activity.record(kind, jobId, table, column, operation, true, null);
            return result;
        } catch (RuntimeException e) {
            String message = e instanceof org.springframework.web.server.ResponseStatusException rse && rse.getReason() != null ? rse.getReason() : e.getMessage();
            activity.record(kind, jobId, table, column, operation, false, message);
            throw e;
        }
    }

    @GetMapping("/status")
    public ResponseEntity<AgentStatusResponse> getAgentStatus() {
        return ResponseEntity.ok(new AgentStatusResponse(
                agentService.getInstitutionId(),
                agentService.getInstitutionName(),
                "ACTIVE_ONLINE",
                "MP-SPDZ",
                agentService.isAnonCredsEngineAvailable()
        ));
    }

    /** Round 1: yerel değeri okur, ZKP üretir, maskeyi seçer ve iş sertifikasını döner. Ham değer ve maske ajandan çıkmaz. */
    @PostMapping("/mpc/engine/prepare")
    public ResponseEntity<AgentEnginePrepareResponse> enginePrepare(@RequestBody AgentEnginePrepareRequest request) {
        AgentEngineInit init = request == null ? null : request.init();
        SignedStatements.Plan plan = readable(init == null ? null : init.plan());
        return ResponseEntity.ok(logged("MPC", init == null ? null : init.jobId(), plan == null ? null : plan.datasetName(),
                plan == null ? null : plan.targetMetric(), plan == null ? null : operationLabel(plan), () -> agentService.enginePrepare(request)));
    }

    /** Etkinlik kaydı için planın okunur alanları; plan bozuksa kayıt boş kalır, reddi QueryPlan verir. */
    private static SignedStatements.Plan readable(String statement) {
        try {
            return statement == null ? null : SignedStatements.parsePlan(statement);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String operationLabel(SignedStatements.Plan plan) {
        return plan.operation() + ("THRESHOLD".equals(plan.outputMode()) ? " / eşik" : "");
    }

    /** Round 2: imzalı bildirimi doğrular, MP-SPDZ tarafını çalıştırır ve maskeyi tüketici anahtarıyla şifreler. */
    @PostMapping("/mpc/engine/run")
    public ResponseEntity<AgentEngineRunResponse> engineRun(@RequestBody AgentEngineRunRequest request) {
        return ResponseEntity.ok(agentService.engineRun(request));
    }

    /** İşi iptal eder: oturum silinir, motor o işin sürecini öldürür ve anahtarlarını siler. Koordinatör imzası zorunludur. */
    @PostMapping("/mpc/engine/abort")
    public ResponseEntity<Map<String, Object>> engineAbort(@RequestBody AgentEngineAbortRequest request) {
        return ResponseEntity.ok(agentService.engineAbort(request));
    }

    /** Sonuç imzalarını doğrulayan kurum anahtarı; yönetici onayında karşılaştırılabilir. */
    @GetMapping("/mpc/attestation-key")
    public ResponseEntity<Map<String, String>> attestationKey() {
        return ResponseEntity.ok(agentService.getAttestationKey());
    }

    /** Veri seti belgesi: değerler yalnızca Pedersen taahhüdü olarak çıkar. */
    @PostMapping("/chamber/mint-vc")
    public ResponseEntity<Map<String, Object>> mintChamberVc(@RequestBody MintVcRequest request) {
        return ResponseEntity.ok(logged("YAYIN", request.chamberId(), request.tableName(), null, null,
                () -> agentService.mintChamberVc(request.chamberId(), request.category(), request.tableName())));
    }

    @ExceptionHandler(org.springframework.web.server.ResponseStatusException.class)
    public ResponseEntity<Map<String, Object>> handleResponseStatus(org.springframework.web.server.ResponseStatusException ex) {
        return ResponseEntity.status(ex.getStatusCode()).body(Map.of(
                "status", "ERROR",
                "errorType", "SCHEMA_ERROR",
                "message", ex.getReason() != null ? ex.getReason() : ex.getMessage(),
                "institutionId", agentService.getInstitutionId()
        ));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(Map.of(
                "status", "ERROR",
                "errorType", "VALIDATION_ERROR",
                "message", ex.getMessage(),
                "institutionId", agentService.getInstitutionId()
        ));
    }

    public record MintVcRequest(String chamberId, String category, String tableName) {}

    public record PredicateRequirement(
            @JsonProperty("name") String name,
            @JsonProperty("pType") String pType,
            @JsonProperty("pValue") long pValue
    ) {}

    /** Kurumun sonuç imza anahtarı (Ed25519, X.509 hex) ve eşlediği veri seti anahtarları, sıralı. */
    public record AgentNodeIdentity(String institutionId, String publicKeyHex, List<String> datasets) {}

    public record AgentStatusResponse(
            String institutionId,
            String institutionName,
            String status,
            String mpcEngine,
            boolean anonCredsConnected
    ) {}

    public record AgentZkpProofRequest(
            String presentationRequestId,
            String nonce,
            List<PredicateRequirement> requestedPredicates,
            String schemaName,
            String datasetName
    ) {}

    public record AgentZkpProofResponse(
            String presentationId,
            String institutionId,
            String presentationRequestId,
            String nonce,
            String proofSystem,
            Map<String, Object> disclosedAttributes,
            Map<String, Boolean> predicatesProved,
            String proofJson,
            long generationTimeMs,
            String createdAt,
            String status,
            boolean rawAttributesExposed,
            String securityGuarantee,
            /** Koordinatörün bağımsız doğrulaması için KAMUSAL kanıt malzemesi (presentation, presentationRequest, schema, credentialDefinition). */
            Map<String, Object> artifacts
    ) {}

    /** Tüketici anahtarıyla şifreli değer: tek kurumda sonuç, MP-SPDZ'de kurumun maskesi. */
    public record EncryptedConsumerValue(
            int partyId,
            String encryptedData,
            String algorithm
    ) {}

    /** Koşul kanıtı tüketici anahtarına şifrelidir: kanıtlanan koşul cevabı ele verdiği için koordinatör okuyamaz. */
    public record AgentPredicateProof(String wrappedKey, String iv, String ciphertext, String signature) {}

    /** Kurumun imzaladığı sonuç bildirimi: koordinatör içeriği değiştirirse tüketici fark eder. */
    public record AgentAttestation(String payload, String signature) {}

    public record AgentEngineInit(
            @JsonProperty("jobId") String jobId,
            @JsonProperty("partyId") int partyId,
            @JsonProperty("requestedPredicates") List<PredicateRequirement> requestedPredicates,
            @JsonProperty("nonce") String nonce,
            @JsonProperty("schemaName") String schemaName,
            /** partyId -> kurum ajanının taban URL'i. */
            @JsonProperty("peerEndpoints") Map<Integer, String> peerEndpoints,
            /** Koordinatörün imzaladığı kanonik iş bildirimi ve Ed25519 imzası (hex). */
            @JsonProperty("jobManifest") String jobManifest,
            @JsonProperty("jobManifestSignature") String jobManifestSignature,
            /**
             * Query-to-Crypto'nun plan1 bildirimi: sorgunun anlamı (veri seti, sütun, işlem, eşik, protokol, yeniden yapılandırma
             * eşiği) yalnızca buradadır. Kurum alanları iş bildirimindeki kurum sayısı ve sorgu anlamından yeniden türetir.
             */
            @JsonProperty("plan") String plan
    ) {}

    public record AgentEnginePrepareRequest(
            @JsonProperty("init") AgentEngineInit init
    ) {}

    public record AgentEnginePrepareResponse(
            String institutionId,
            int partyId,
            AgentZkpProofResponse zkpProof,
            String certPem,
            String status
    ) {}

    public record AgentEngineRunRequest(
            @JsonProperty("jobId") String jobId,
            @JsonProperty("basePort") int basePort,
            /** partyId -> o işe özel MP-SPDZ sertifikası (PEM). */
            @JsonProperty("certs") Map<Integer, String> certs,
            @JsonProperty("consumerPublicKey") String consumerPublicKey,
            /** Kanonik: jobId|protokol|eşik|basePort|tüketiciAnahtarSHA256|1=sertSHA256,2=sertSHA256 */
            @JsonProperty("runManifest") String runManifest,
            @JsonProperty("runManifestSignature") String runManifestSignature,
            /** Tek kurumlu eşik sorgusunda tüketicinin nonce'u: koşul kanıtı buna bağlanır, koordinatör değiştirirse tüketici fark eder. */
            @JsonProperty("proofNonce") String proofNonce
    ) {}

    /** Koordinatörün imzalı iptali: abort|iş|geçerlilikEpochSn. */
    public record AgentEngineAbortRequest(
            @JsonProperty("jobId") String jobId,
            @JsonProperty("abortManifest") String abortManifest,
            @JsonProperty("abortManifestSignature") String abortManifestSignature
    ) {}

    public record AgentEngineRunResponse(
            String institutionId,
            int partyId,
            /** sonuç + tüm maskeler. Tek başına sonuç hakkında bilgi vermez; her taraf aynı değeri döner ve imzalar. */
            String maskedResult,
            EncryptedConsumerValue consumerEncryptedMask,
            String status,
            AgentAttestation attestation,
            /** Tek kurumlu eşik sorgusunun koşul kanıtı (tüketici anahtarına mühürlü); diğer sorgularda null. */
            AgentPredicateProof predicateProof
    ) {}
}
