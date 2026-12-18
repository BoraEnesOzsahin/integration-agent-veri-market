package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.AgentAttestation;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;

/** Kurumun sonuç bildirimini (v4) kendi kalıcı anahtarıyla imzalar; tüketici bu imzayı tarayıcıda doğrular. */
@Component
public class ResultAttestor {

    private final AgentChamberVcService chamberVcService;
    private final String institutionId;

    public ResultAttestor(AgentChamberVcService chamberVcService, @Value("${agent.institution-id}") String institutionId) {
        this.chamberVcService = chamberVcService;
        this.institutionId = institutionId;
    }

    /** masked: MPC'de maskeli sonuç, tek kurumda null. inputCheck: Shamir'de "poseidon:…", diğerlerinde boş. */
    public AgentAttestation attest(String jobId, int partyId, int parties, int reconstructionThreshold, String protocol, String datasetName,
                                   String targetMetric, QuerySpec spec, String consumerKey, String encrypted, String masked, String inputCheck) {
        String payload = SignedStatements.attestation(institutionId, jobId, partyId, parties, reconstructionThreshold, protocol, datasetName,
                targetMetric, spec.denominator(), spec.operation(), spec.output(), spec.comparator(), spec.threshold(),
                spec.isThreshold() ? spec.compareValue() : "", QuerySemantics.VERSION, consumerKey, encrypted,
                masked != null ? masked : "", inputCheck);
        return new AgentAttestation(payload, chamberVcService.signAttestation(payload));
    }

    /** Sonuç imzalarını doğrulayan anahtar; yönetici onayında karşılaştırılabilir. */
    public Map<String, String> attestationKey() {
        return Map.of("institutionId", institutionId, "algorithm", "Ed25519", "publicKeyHex", chamberVcService.attestationPublicKeyHex());
    }

    /** Koşul kanıtı paketinin imzası (zkpproof|v1). */
    public String signProofPackage(String jobId, String proofPackage) {
        return chamberVcService.signAttestation(SignedStatements.zkpProof(institutionId, jobId, proofPackage));
    }
}
