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

    /** Kurum, planın protokolünü, eşiğini ve girdi kontrolünü kurum sayısından kendisi türetir. */
    @Test
    void protocolAndThresholdFollowPartyCount() {
        for (JsonNode p : V.path("parties")) {
            int n = p.path("parties").asInt();
            String protocol = QuerySemantics.protocol(n);
            assertEquals(p.path("protocol").asText(), protocol, p.toString());
            assertEquals(p.path("engineProtocol").asText(), QuerySemantics.engineProtocol(protocol), p.toString());
            assertEquals(p.path("reconstructionThreshold").asInt(), QuerySemantics.reconstructionThreshold(n), p.toString());
            assertEquals(p.path("inputCheck").asBoolean(), QuerySemantics.inputCheck(protocol), p.toString());
        }
        assertThrows(IllegalArgumentException.class, () -> QuerySemantics.protocol(0));
    }

    /** Açılan değerin modülü protokole göre: tek kurum ve halka 2^128, Shamir BN254. */
    @Test
    void outputModulusFollowsProtocol() {
        JsonNode m = V.path("constants").path("outputModulus");
        assertEquals(new BigInteger(m.path("local").asText()), QuerySemantics.outputModulus("LOCAL_SINGLE_NODE"));
        assertEquals(new BigInteger(m.path("semi2k").asText()), QuerySemantics.outputModulus("MPC_SEMI2K"));
        assertEquals(new BigInteger(m.path("malicious-shamir").asText()), QuerySemantics.outputModulus("MPC_SHAMIR"));
        for (JsonNode p : V.path("parties")) {
            assertEquals(new BigInteger(p.path("outputModulus").asText()), QuerySemantics.outputModulus(p.path("protocol").asText()), p.toString());
        }
    }

    @Test
    void thresholdValuesAndCompareValues() {
        for (JsonNode t : V.path("thresholdValues")) {
            String op = t.path("operation").asText();
            String value = t.path("value").asText();
            int parties = t.path("parties").asInt();
            assertEquals(t.path("valid").asBoolean(), QuerySemantics.validThresholdValue(op, value, parties), t.toString());
            if (t.path("valid").asBoolean()) {
                assertEquals(new BigInteger(t.path("compareValue").asText()), QuerySemantics.compareValue(op, value, parties), t.toString());
            } else {
                assertThrows(IllegalArgumentException.class, () -> QuerySemantics.compareValue(op, value, parties), t.toString());
            }
        }
    }

    /** Tek kurumda değer, kurumun ham verisidir: yalnızca eşik çıktısı. */
    @Test
    void valueOutputNeedsTwoInstitutions() {
        assertEquals(V.path("constants").path("minValueParties").asInt(), QuerySemantics.MIN_VALUE_PARTIES);
        assertEquals(V.path("constants").path("integerThresholdBound").asText(), QuerySemantics.INTEGER_THRESHOLD_BOUND.toString());
        assertEquals(V.path("constants").path("maxThresholdDigits").asInt(), QuerySemantics.MAX_THRESHOLD_DIGITS);
        for (JsonNode o : V.path("outputs")) {
            boolean value = o.path("outputMode").asText().equals("VALUE");
            assertEquals(o.path("allowed").asBoolean(), !value || QuerySemantics.valueOutputAllowed(o.path("parties").asInt()), o.toString());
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
                BigInteger cv = QuerySemantics.compareValue(op, r.path("thresholdValue").asText(), r.path("values").size());
                assertEquals(r.path("compareValue").asText(), cv.toString(), r.toString());
                got = QuerySemantics.thresholdResult(op, r.path("comparator").asText(), cv, a, b);
            } else {
                got = op.equals("RATIO") ? QuerySemantics.ratioValue(a, b) : a;
            }
            assertEquals(new BigInteger(r.path("result").asText()), got, r.toString());
        }
    }
}
