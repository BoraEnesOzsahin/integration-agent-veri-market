package com.ayrotek.agent.service;

import java.math.BigInteger;
import java.util.List;

/** İşlem ve çıktı biçimi. Kurum bunu imzalar: koordinatör sorguyu değiştirirse tüketici fark eder. Kurallar QuerySemantics'tedir. */
record QuerySpec(String operation, String denominator, String output, String comparator, String threshold) {

    static QuerySpec of(String operation, String denominator, String output, String comparator, String threshold) {
        String op = operation == null || operation.isBlank() ? "SUM" : operation.trim().toUpperCase();
        String out = output == null || output.isBlank() ? "VALUE" : output.trim().toUpperCase();
        if (!List.of("SUM", "PRODUCT", "RATIO").contains(op) || !List.of("VALUE", "THRESHOLD").contains(out)) {
            throw badQuery("Desteklenmeyen işlem veya çıktı: " + op + "/" + out);
        }
        String den = "";
        if ("RATIO".equals(op)) {
            den = denominator == null ? "" : denominator.trim();
            if (!den.matches("^[a-zA-Z0-9_]+$")) {
                throw badQuery("Oran için payda sütunu gerekli.");
            }
        }
        String cmp = "";
        String limit = "";
        if ("THRESHOLD".equals(out)) {
            cmp = comparator == null ? "" : comparator.trim();
            limit = threshold == null ? "" : threshold.trim();
            if (!QuerySemantics.COMPARATORS.contains(cmp)) {
                throw badQuery("Eşik karşılaştırması geçersiz: " + cmp);
            }
            if (!QuerySemantics.validThresholdValue(op, limit)) {
                throw badQuery("Eşik değeri geçersiz: " + limit);
            }
        }
        return new QuerySpec(op, den, out, cmp, limit);
    }

    private static org.springframework.web.server.ResponseStatusException badQuery(String message) {
        return new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.BAD_REQUEST, message);
    }

    /**
     * Plan Query-to-Crypto'dan gelir; kurum onu kendi hesabıyla karşılaştırır. Sorgu anlamı sürümü farklıysa veya plandaki
     * karşılaştırma değeri kurumun eşikten hesapladığıyla aynı değilse sorgu çalıştırılmaz.
     */
    void requirePlan(String planCompareValue, String planSemanticsVersion) {
        if (!QuerySemantics.VERSION.equals(planSemanticsVersion)) {
            throw badQuery("Sorgu anlamı sürümü uyuşmuyor: plan " + planSemanticsVersion + ", kurum ajanı " + QuerySemantics.VERSION
                    + ". Ajan veya Query-to-Crypto güncellenmeli.");
        }
        String own = isThreshold() ? compareValue() : "";
        if (!own.equals(planCompareValue == null ? "" : planCompareValue.trim())) {
            throw badQuery("Plandaki karşılaştırma değeri (" + planCompareValue + ") kurumun eşikten hesapladığıyla (" + own
                    + ") uyuşmuyor; sorgu çalıştırılmadı.");
        }
    }

    boolean isRatio() {
        return "RATIO".equals(operation);
    }

    boolean isThreshold() {
        return "THRESHOLD".equals(output);
    }

    /** Devreye giden karşılaştırma değeri: oranda eşik x 10^4, diğerlerinde eşiğin kendisi. */
    String compareValue() {
        return QuerySemantics.compareValue(operation, threshold).toString();
    }

    /** Tek kurum: devrenin vereceği sonucun aynısı. */
    BigInteger localResult(BigInteger value, BigInteger denominatorValue) {
        if (!isThreshold()) {
            return isRatio() ? QuerySemantics.ratioValue(value, denominatorValue) : value;
        }
        return QuerySemantics.thresholdResult(operation, comparator, new BigInteger(compareValue()), value, denominatorValue);
    }
}
