package com.ayrotek.agent.service;

import java.math.BigInteger;
import java.time.Duration;

/**
 * Tek kurumun motoru: MPC yoktur ve yalnızca eşik (evet / hayır) cevabı verir; tek kurumun değeri ham veridir. Sonuç kurumda sorgu anlamıyla ({@link QuerySemantics}) hesaplanır. Çıktı çok kurumdakiyle aynı
 * biçimdedir: (sonuç + kurumun maskesi) mod çıktı modülü (2^128). Maske tüketici anahtarına şifrelenir; koordinatör yalnızca
 * maskeli değeri görür ve tüketici sonucu MPC sonucuyla aynı yoldan açar. Böylece tek kurumlu ve çok kurumlu sorgu aynı
 * hazırlık / çalıştırma akışından, aynı bildirimlerle geçer.
 */
final class LocalEngine implements MpcEngine {

    /** Ağ, sertifika ve süreç yoktur: hazırlıkta yalnızca boş sertifika döner. */
    @Override
    public String prepare(Prepare request, Duration timeout) {
        if (request.parties() != 1) {
            throw new IllegalArgumentException("Yerel motor yalnızca tek kurumlu sorguyu çalıştırır.");
        }
        return "";
    }

    @Override
    public String run(Run request, Duration timeout) {
        if (request.parties() != 1) {
            throw new IllegalArgumentException("Yerel motor yalnızca tek kurumlu sorguyu çalıştırır.");
        }
        return mask(result(request.query(), request.input(), request.denominator()), request.mask()).toString();
    }

    /** Devrenin bir kurum için vereceği eşik cevabının aynısı: 0 hayır, 1 evet, 2 payda sıfır. Değer çıktısı yoktur. */
    static BigInteger result(Query query, BigInteger value, BigInteger denominator) {
        // Tek kurumda değer, kurumun ham verisidir: plan kabulünde de reddedilir, motor da hiç üretmez
        if (!"THRESHOLD".equals(query.outputMode())) {
            throw new IllegalArgumentException("Tek kurumlu sorguda değer açılmaz; yalnızca eşik sorgusu çalışır.");
        }
        boolean ratio = "RATIO".equals(query.operation());
        return QuerySemantics.thresholdResult(query.operation(), query.comparator(), new BigInteger(query.compareValue()), value,
                ratio ? denominator : BigInteger.ONE);
    }

    /** (sonuç + maske) mod 2^128; negatif sonuç modülün üst yarısına düşer, tüketici onu negatif okur. */
    static BigInteger mask(BigInteger result, BigInteger mask) {
        return result.add(mask).mod(QuerySemantics.outputModulus(QuerySemantics.protocol(1)));
    }

    @Override
    public boolean abort(String jobId) {
        return true;
    }
}
