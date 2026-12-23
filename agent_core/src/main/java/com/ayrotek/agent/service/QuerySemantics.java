package com.ayrotek.agent.service;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;

/**
 * Sorgu anlamı (qs3), kurum ajanındaki uygulaması. Query-to-Crypto, koordinatör, MP-SPDZ motoru ve tüketicinin tarayıcısı aynı
 * kuralları ayrı ayrı uygular; hepsi ../query-semantics/query-semantics.json içindeki ortak test vektörlerini birebir üretmelidir.
 * Kurum, sürümü ve karşılaştırma değerini imzalar: farklı sürümdeki taraflarla hesaplanmış sonuç tarayıcıda kabul edilmez.
 */
public final class QuerySemantics {

    public static final String VERSION = "qs3";
    /** Değer çıktısı için gereken en az kurum sayısı: tek kurumda değer, kurumun ham verisidir ve hiç açılmaz. */
    public static final int MIN_VALUE_PARTIES = 2;
    /** Çarpımda kurum girdisinin sınırı (|x| &lt; 2^40) ve en fazla kurum sayısı. */
    public static final BigInteger PRODUCT_INPUT_BOUND = BigInteger.ONE.shiftLeft(40);
    public static final int MAX_PRODUCT_PARTIES = 5;
    /** Toplam eşiğinin ve çarpım eşiğinin alt sınırı olan mutlak değer sınırı: 10^18. */
    public static final BigInteger INTEGER_THRESHOLD_BOUND = BigInteger.TEN.pow(18);
    /** Tam sayı eşiğinde en fazla basamak: 2^200 (beş kurumun en büyük çarpımı) 61 basamaktır. */
    public static final int MAX_THRESHOLD_DIGITS = 61;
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

    /** Kurum sayısına göre protokol: 1 yerel, 2 semi2k halkası, 3 ve üzeri Shamir. */
    public static String protocol(int parties) {
        if (parties < 1) {
            throw new IllegalArgumentException("Kurum sayısı en az 1 olmalı.");
        }
        return parties == 1 ? "LOCAL_SINGLE_NODE" : parties == 2 ? "MPC_SEMI2K" : "MPC_SHAMIR";
    }

    /** MP-SPDZ'nin protokol adı; yerel hesaplamada boştur. */
    public static String engineProtocol(String protocol) {
        return switch (protocol) {
            case "MPC_SEMI2K" -> "semi2k";
            case "MPC_SHAMIR" -> "malicious-shamir";
            default -> "";
        };
    }

    /** Sonucu açmak için gereken taraf sayısı: halkada hepsi, Shamir'de çoğunluk (2T &lt; N). */
    public static int reconstructionThreshold(int parties) {
        return switch (protocol(parties)) {
            case "LOCAL_SINGLE_NODE" -> 1;
            case "MPC_SEMI2K" -> parties;
            default -> (parties - 1) / 2 + 1;
        };
    }

    /** Taahhütlerin ve Shamir devresinin alanı: BN254 skaler alanı. */
    public static final BigInteger BN254_PRIME = new BigInteger("21888242871839275222246405745257275088548364400416034343698204186575808495617");

    /**
     * Açılan değerin (sonuç + bütün maskeler) modülü: tek kurum ve semi2k halkası 2^128, Shamir BN254. Tüketici maskeleri bu modülle
     * çıkarır ve modülün yarısından büyük değeri negatif okur.
     */
    public static BigInteger outputModulus(String protocol) {
        return switch (protocol) {
            case "LOCAL_SINGLE_NODE", "MPC_SEMI2K" -> BigInteger.ONE.shiftLeft(128);
            case "MPC_SHAMIR" -> BN254_PRIME;
            default -> throw new IllegalArgumentException("Bilinmeyen protokol: " + protocol);
        };
    }

    /** Girdiler yayınlanmış Poseidon taahhütleriyle yalnızca Shamir'de (BN254 alanında) doğrulanabilir. */
    public static boolean inputCheck(String protocol) {
        return "MPC_SHAMIR".equals(protocol);
    }

    /** Değer (VALUE) çıktısı yalnızca en az iki kurumla açılır; tek kurum yalnızca eşik (evet / hayır) sorgusuna cevap verir. */
    public static boolean valueOutputAllowed(int parties) {
        return parties >= MIN_VALUE_PARTIES;
    }

    /**
     * Tam sayı eşiğinin mutlak değer sınırı (hariç): toplamda 10^18; çarpımda max(10^18, 2^40^n), yani n kurumun olabilecek en büyük
     * çarpımı. Çarpımda kurum sayısı 1..MAX_PRODUCT_PARTIES dışındaysa sınır yoktur (null).
     */
    public static BigInteger thresholdBound(String operation, int parties) {
        if ("PRODUCT".equals(operation)) {
            return parties < 1 || parties > MAX_PRODUCT_PARTIES ? null : INTEGER_THRESHOLD_BOUND.max(PRODUCT_INPUT_BOUND.pow(parties));
        }
        return INTEGER_THRESHOLD_BOUND;
    }

    /**
     * Oranda en fazla 11 tam ve 4 ondalık basamak. Toplam ve çarpımda en fazla 61 basamaklı tam sayı, |değer| &lt;
     * {@link #thresholdBound}.
     */
    public static boolean validThresholdValue(String operation, String value, int parties) {
        if (value == null) {
            return false;
        }
        if ("RATIO".equals(operation)) {
            return value.matches("^-?\\d{1,11}(\\.\\d{1,4})?$");
        }
        BigInteger bound = thresholdBound(operation, parties);
        return bound != null && value.matches("^-?\\d{1," + MAX_THRESHOLD_DIGITS + "}$") && new BigInteger(value).abs().compareTo(bound) < 0;
    }

    /** Devrenin karşılaştırdığı tam sayı: oranda eşik x 10^4 (kesin), diğerlerinde eşiğin kendisi. */
    public static BigInteger compareValue(String operation, String thresholdValue, int parties) {
        if (!validThresholdValue(operation, thresholdValue, parties)) {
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
