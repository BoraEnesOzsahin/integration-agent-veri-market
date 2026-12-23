package com.ayrotek.agent.service;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/**
 * Kurumun kabul ettiği Query-to-Crypto planı. Sorgunun anlamı yalnızca plan1 bildirimindedir; kurum koordinatörün sözüne güvenmez:
 * protokolü, yeniden yapılandırma eşiğini, girdi kontrolünü ve karşılaştırma değerini işteki kurum sayısı ve sorgu anlamından
 * ({@link QuerySemantics}) kendisi türetir ve bildirimdekiyle karşılaştırır. Biri farklıysa sorgu çalışmaz (HTTP 400).
 * Kurum, kabul ettiği planın özetini ({@link #planHash()}) sonuç bildiriminde imzalar; tüketici aynı özeti kendisi hesaplar.
 */
public record QueryPlan(String statement, String planHash, String protocol, int parties, int reconstructionThreshold,
                        boolean inputCheck, String datasetName, String targetMetric, QuerySpec spec) {

    private static final String NAME = "^[a-zA-Z0-9_]+$";

    /** parties: işteki kurum sayısı (MPC'de koordinatörün imzalı iş bildiriminden, tek kurumda 1). */
    public static QueryPlan accept(String statement, int parties) {
        SignedStatements.Plan p;
        try {
            p = SignedStatements.parsePlan(statement);
        } catch (IllegalArgumentException e) {
            throw refused("Sorgu planı okunamadı: " + e.getMessage());
        }
        if (!QuerySemantics.VERSION.equals(p.semanticsVersion())) {
            throw refused("Sorgu anlamı sürümü uyuşmuyor: plan " + p.semanticsVersion() + ", kurum ajanı " + QuerySemantics.VERSION
                    + ". Ajan veya Query-to-Crypto güncellenmeli.");
        }
        if (p.parties() != parties) {
            throw refused("Sorgu planı " + p.parties() + " kurum için derlenmiş; bu işte " + parties + " kurum var.");
        }
        String protocol = QuerySemantics.protocol(parties);
        int t = QuerySemantics.reconstructionThreshold(parties);
        boolean inputCheck = QuerySemantics.inputCheck(protocol);
        if (!protocol.equals(p.protocol()) || t != p.reconstructionThreshold() || inputCheck != p.inputCheck()) {
            throw refused("Sorgu planının protokolü veya eşiği sorgu anlamıyla uyuşmuyor: plan " + p.protocol() + " (t=" + p.reconstructionThreshold()
                    + "), " + parties + " kurum için " + protocol + " (t=" + t + ") olmalı; sorgu çalıştırılmadı.");
        }
        if (!p.datasetName().matches(NAME) || !p.targetMetric().matches(NAME)) {
            throw refused("Sorgu planındaki veri seti veya sütun adı geçersiz.");
        }
        QuerySpec spec = QuerySpec.of(p.operation(), p.denominatorMetric(), p.outputMode(), p.comparator(), p.thresholdValue(), parties);
        // QuerySpec boş işlemi SUM sayar ve kullanılmayan alanları atar: plan bunları açıkça ve tam taşımalıdır
        if (!spec.operation().equals(p.operation()) || !spec.output().equals(p.outputMode()) || !spec.denominator().equals(p.denominatorMetric())
                || !spec.comparator().equals(p.comparator()) || !spec.threshold().equals(p.thresholdValue())) {
            throw refused("Sorgu planı bu işlem için gereksiz veya eksik alan taşıyor.");
        }
        String own = spec.isThreshold() ? spec.compareValue() : "";
        if (!own.equals(p.compareValue())) {
            throw refused("Plandaki karşılaştırma değeri (" + p.compareValue() + ") kurumun eşikten hesapladığıyla (" + own
                    + ") uyuşmuyor; sorgu çalıştırılmadı.");
        }
        return new QueryPlan(statement, SignedStatements.sha256Hex(statement), protocol, parties, t, inputCheck, p.datasetName(),
                p.targetMetric(), spec);
    }

    /** Tek kurum: MPC yoktur, sonuç kurumda hesaplanır ({@link LocalEngine}). */
    public boolean local() {
        return "LOCAL_SINGLE_NODE".equals(protocol);
    }

    /** MP-SPDZ'nin protokol adı; tek kurumda boştur. */
    public String engineProtocol() {
        return QuerySemantics.engineProtocol(protocol);
    }

    /** Her kurumun okuduğu sütunlar: oranda pay ve payda, diğerlerinde tek sütun. */
    public List<String> columns() {
        return spec.isRatio() ? List.of(targetMetric, spec.denominator()) : List.of(targetMetric);
    }

    private static ResponseStatusException refused(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
