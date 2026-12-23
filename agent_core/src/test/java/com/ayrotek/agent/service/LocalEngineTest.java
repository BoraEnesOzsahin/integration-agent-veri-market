package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tek kurumun motoru, ortak sorgu anlamı vektörlerinin (../query-semantics) sonuçlarını üretir ve sonucu MPC'deki gibi maskeli
 * açar: tüketici maskeyi 2^128 modülüyle çıkarınca sonucu (negatifse negatif olarak) bulur.
 */
class LocalEngineTest {

    private static final JsonNode V = QuerySemanticsVectorsTest.load();
    private static final BigInteger M = BigInteger.ONE.shiftLeft(128);
    private final LocalEngine engine = new LocalEngine();

    /** Tüketicinin yaptığı: (açılan − maske) mod M, M/2'den büyükse negatif. */
    private static BigInteger open(BigInteger masked, BigInteger mask) {
        BigInteger r = masked.subtract(mask).mod(M);
        return r.compareTo(M.shiftRight(1)) > 0 ? r.subtract(M) : r;
    }

    @Test
    void producesTheSharedResultsAndOpensThemLikeMpc() {
        BigInteger mask = new BigInteger("123456789012345678901234567890123456789012345678901234567"); // > 2^128: tüketici yine açar
        for (JsonNode r : V.path("results")) {
            String op = r.path("operation").asText();
            // Tek kurumun girdisi, vektördeki kurumların birleşik değeridir: kural aynıdır
            BigInteger a = op.equals("PRODUCT") ? BigInteger.ONE : BigInteger.ZERO;
            for (JsonNode v : r.path("values")) {
                a = op.equals("PRODUCT") ? a.multiply(new BigInteger(v.asText())) : a.add(new BigInteger(v.asText()));
            }
            BigInteger b = BigInteger.ZERO;
            for (JsonNode d : r.path("denominators")) {
                b = b.add(new BigInteger(d.asText()));
            }
            boolean threshold = r.path("outputMode").asText().equals("THRESHOLD");
            MpcEngine.Query q = new MpcEngine.Query(op, r.path("outputMode").asText(), threshold ? r.path("comparator").asText() : null,
                    threshold ? r.path("compareValue").asText() : null);
            MpcEngine.Run run = new MpcEngine.Run("q", 1, 1, 1, "", q, a, b, false, List.of(), List.of(), mask, List.of("h"),
                    Map.of(1, ""), 0, 0);
            if (!threshold) {
                // Tek kurumda değer, kurumun ham verisidir: motor üretmez
                assertThrows(IllegalArgumentException.class, () -> engine.run(run, Duration.ofSeconds(1)), r.toString());
                continue;
            }
            String masked = engine.run(run, Duration.ofSeconds(1));
            assertEquals(new BigInteger(r.path("result").asText()), open(new BigInteger(masked), mask), r.toString());
            assertTrue(new BigInteger(masked).signum() >= 0 && new BigInteger(masked).compareTo(M) < 0, "açılan değer modülün içinde");
        }
    }

    @Test
    void runsOnlyForOneInstitution() {
        MpcEngine.Query q = new MpcEngine.Query("SUM", "VALUE", null, null);
        assertEquals("", engine.prepare(new MpcEngine.Prepare("q", 1, 1, "", q, false, 0), Duration.ofSeconds(1)));
        assertThrows(IllegalArgumentException.class, () -> engine.prepare(new MpcEngine.Prepare("q", 1, 2, "semi2k", q, false, 0),
                Duration.ofSeconds(1)));
        assertThrows(IllegalArgumentException.class, () -> engine.run(new MpcEngine.Run("q", 1, 2, 2, "semi2k", q, BigInteger.ONE,
                BigInteger.ZERO, false, List.of(), List.of(), BigInteger.ONE, List.of("a", "b"), Map.of(), 0, 0), Duration.ofSeconds(1)));
    }
}
