package com.ayrotek.agent.service;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;

/**
 * Sorgu anlamı (qs1), kurum ajanındaki uygulaması. Query-to-Crypto, koordinatör, MP-SPDZ motoru ve tüketicinin tarayıcısı aynı
 * kuralları ayrı ayrı uygular; hepsi ../query-semantics/query-semantics.json içindeki ortak test vektörlerini birebir üretmelidir.
 * Kurum, sürümü ve karşılaştırma değerini imzalar: farklı sürümdeki taraflarla hesaplanmış sonuç tarayıcıda kabul edilmez.
 */
public final class QuerySemantics {

    public static final String VERSION = "qs1";
    /** Oran değeri 24 kesir bitiyle sabit noktalıdır. */
    public static final BigInteger FIXED_SCALE = BigInteger.ONE.shiftLeft(24);
    /** Oran değerinde "payda sıfır" işareti; geçerli sonuç aralığının dışındadır. */
    public static final BigInteger RATIO_UNDEFINED = BigInteger.ONE.shiftLeft(62);
    /** Eşik sorgusunda "payda sıfır" cevabı (0 hayır, 1 evet). */
    public static final BigInteger THRESHOLD_UNDEFINED = BigInteger.TWO;
    /** Oran eşiği en fazla 4 ondalıklıdır; karşılaştırma değeri eşik x 10^4'tür. */
    public static final int RATIO_THRESHOLD_DECIMALS = 4;
    private static final BigInteger RATIO_THRESHOLD_SCALE = BigInteger.TEN.pow(RATIO_THRESHOLD_DECIMALS);
    public static final List<String> COMPARATORS = List.of(">", ">=", "<", "<=");

    private QuerySemantics() {}

    /** Oranda en fazla 11 tam ve 4 ondalık basamak; diğerlerinde en fazla 18 basamaklı tam sayı. */
    public static boolean validThresholdValue(String operation, String value) {
        return value != null && value.matches("RATIO".equals(operation) ? "^-?\\d{1,11}(\\.\\d{1,4})?$" : "^-?\\d{1,18}$");
    }

    /** Devrenin karşılaştırdığı tam sayı: oranda eşik x 10^4 (kesin), diğerlerinde eşiğin kendisi. */
    public static BigInteger compareValue(String operation, String thresholdValue) {
        if (!validThresholdValue(operation, thresholdValue)) {
            throw new IllegalArgumentException("Eşik değeri geçersiz: " + thresholdValue);
        }
        BigDecimal value = new BigDecimal(thresholdValue);
        return ("RATIO".equals(operation) ? value.movePointRight(RATIO_THRESHOLD_DECIMALS) : value).toBigIntegerExact();
    }

    /** Oran değeri: pay x 2^24 / payda, sıfıra doğru kesilir; payda sıfırsa RATIO_UNDEFINED. */
    public static BigInteger ratioValue(BigInteger numerator, BigInteger denominator) {
        return denominator.signum() == 0 ? RATIO_UNDEFINED : numerator.multiply(FIXED_SCALE).divide(denominator);
    }

    /**
     * Eşik cevabı (1 evet, 0 hayır). Oran bölünmeden, rasyonel olarak kesin karşılaştırılır:
     * pay/payda ? c/10^4  ⇔  (pay x 10^4 - c x payda) x işaret(payda) ? 0. Payda sıfırsa THRESHOLD_UNDEFINED.
     */
    public static BigInteger thresholdResult(String operation, String comparator, BigInteger compareValue,
                                             BigInteger value, BigInteger denominator) {
        BigInteger difference;
        if ("RATIO".equals(operation)) {
            if (denominator.signum() == 0) {
                return THRESHOLD_UNDEFINED;
            }
            difference = value.multiply(RATIO_THRESHOLD_SCALE).subtract(compareValue.multiply(denominator));
            if (denominator.signum() < 0) {
                difference = difference.negate();
            }
        } else {
            difference = value.subtract(compareValue);
        }
        int c = difference.signum();
        boolean ok = switch (comparator) {
            case ">" -> c > 0;
            case ">=" -> c >= 0;
            case "<" -> c < 0;
            case "<=" -> c <= 0;
            default -> throw new IllegalArgumentException("Eşik karşılaştırması geçersiz: " + comparator);
        };
        return ok ? BigInteger.ONE : BigInteger.ZERO;
    }
}
