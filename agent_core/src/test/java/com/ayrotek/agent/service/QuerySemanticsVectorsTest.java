package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** Kurum ajanı, ortak sorgu anlamı vektörlerini (../query-semantics) birebir üretmelidir. */
class QuerySemanticsVectorsTest {

    private static final JsonNode V = load();

    static JsonNode load() {
        Path file = Path.of("..", "query-semantics", "query-semantics.json");
        try {
            return new ObjectMapper().readTree(Files.readString(file));
        } catch (IOException e) {
            throw new IllegalStateException("Ortak sorgu anlamı vektörleri okunamadı: " + file.toAbsolutePath(), e);
        }
    }

    @Test
    void versionAndConstantsMatch() {
        JsonNode c = V.path("constants");
        assertEquals(V.path("version").asText(), QuerySemantics.VERSION);
        assertEquals(BigInteger.ONE.shiftLeft(c.path("fixedScaleBits").asInt()), QuerySemantics.FIXED_SCALE);
        assertEquals(new BigInteger(c.path("ratioUndefinedValue").asText()), QuerySemantics.RATIO_UNDEFINED);
        assertEquals(BigInteger.valueOf(c.path("thresholdUndefinedResult").asInt()), QuerySemantics.THRESHOLD_UNDEFINED);
        assertEquals(BigInteger.valueOf(c.path("ratioThresholdScale").asLong()), BigInteger.TEN.pow(QuerySemantics.RATIO_THRESHOLD_DECIMALS));
    }

    @Test
    void thresholdValuesAndCompareValues() {
        for (JsonNode t : V.path("thresholdValues")) {
            String op = t.path("operation").asText();
            String value = t.path("value").asText();
            assertEquals(t.path("valid").asBoolean(), QuerySemantics.validThresholdValue(op, value), t.toString());
            if (t.path("valid").asBoolean()) {
                assertEquals(new BigInteger(t.path("compareValue").asText()), QuerySemantics.compareValue(op, value), t.toString());
            } else {
                assertThrows(IllegalArgumentException.class, () -> QuerySemantics.compareValue(op, value), t.toString());
            }
        }
    }

    /** Tek kurumda sonuç kurumda hesaplanır: birden çok kurumun toplamıyla aynı kuralla (MPC devresinin sonucuyla aynı). */
    @Test
    void resultsMatch() {
        for (JsonNode r : V.path("results")) {
            String op = r.path("operation").asText();
            BigInteger a = op.equals("PRODUCT") ? BigInteger.ONE : BigInteger.ZERO;
            for (JsonNode v : r.path("values")) {
                a = op.equals("PRODUCT") ? a.multiply(new BigInteger(v.asText())) : a.add(new BigInteger(v.asText()));
            }
            BigInteger b = BigInteger.ZERO;
            for (JsonNode d : r.path("denominators")) {
                b = b.add(new BigInteger(d.asText()));
            }
            BigInteger got;
            if (r.path("outputMode").asText().equals("THRESHOLD")) {
                BigInteger cv = QuerySemantics.compareValue(op, r.path("thresholdValue").asText());
                assertEquals(r.path("compareValue").asText(), cv.toString(), r.toString());
                got = QuerySemantics.thresholdResult(op, r.path("comparator").asText(), cv, a, b);
            } else {
                got = op.equals("RATIO") ? QuerySemantics.ratioValue(a, b) : a;
            }
            assertEquals(new BigInteger(r.path("result").asText()), got, r.toString());
        }
    }
}
