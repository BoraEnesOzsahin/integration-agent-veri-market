package com.ayrotek.agent.service;

import com.ayrotek.agent.controller.IntegrationAgentController.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Map;

/**
 * Kurum ajanının giriş noktası. Sorgu işindeki taraf (tek kurumlu ve çok kurumlu aynı akış) {@link MpcPartySession}'dadır.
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

    private final AgentZkpProverService zkpProverService;
    private final AgentChamberVcService chamberVcService;
    private final ResultAttestor attestor;
    private final MpcPartySession mpc;
    private final ExposurePolicyService exposurePolicy;

    public IntegrationAgentService(AgentZkpProverService zkpProverService, AgentChamberVcService chamberVcService, ResultAttestor attestor,
                                   MpcPartySession mpc, ExposurePolicyService exposurePolicy) {
        this.zkpProverService = zkpProverService;
        this.chamberVcService = chamberVcService;
        this.attestor = attestor;
        this.mpc = mpc;
        this.exposurePolicy = exposurePolicy;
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
}
