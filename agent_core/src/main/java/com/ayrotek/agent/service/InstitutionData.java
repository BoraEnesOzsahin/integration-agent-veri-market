package com.ayrotek.agent.service;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;

/** Kurumun kendi veritabanından okunan değerler. Üretimde {@link DatabaseInstitutionData}; testte bellek içi. */
public interface InstitutionData {

    /** Veritabanına bağlı değilse HTTP 503 ile durur. */
    void requireConnected();

    /** Tablonun sütun toplamı; tablo veya sütun yoksa HTTP 400. */
    BigInteger value(String tableName, String column);

    /** Sorgunun okuduğu sütunların bugünkü değerleri, sütun sırasıyla (oranda pay ve payda). */
    default Map<String, BigInteger> currentValues(String tableName, String targetMetric, QuerySpec spec) {
        Map<String, BigInteger> current = new LinkedHashMap<>();
        current.put(targetMetric, value(tableName, targetMetric));
        if (spec.isRatio()) {
            current.put(spec.denominator(), value(tableName, spec.denominator()));
        }
        return current;
    }
}
