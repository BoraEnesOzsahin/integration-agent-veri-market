package com.ayrotek.agent.service;

import java.math.BigInteger;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Kurumun yanında çalışan MP-SPDZ motoru (mpc_engine). Üretimde {@link HttpMpcEngine}; testte bellek içi.
 * Taraf numaraları burada 1'den başlar; motorun 0'dan başlayan numaralandırmasına çeviri uyarlayıcıdadır.
 * Motorun reddi (girdi taahhüdü veya eşik tutmadı, iş iptal edildi) HTTP 409, motor hatası HTTP 502 olarak yükselir.
 */
public interface MpcEngine {

    /** Devreye giden sorgu biçimi: işlem, çıktı ve eşik sorgusunda karşılaştırma ile karşılaştırma değeri. */
    record Query(String operation, String outputMode, String comparator, String compareValue) {
        static Query of(QuerySpec spec) {
            return new Query(spec.operation(), spec.output(), spec.isThreshold() ? spec.comparator() : null,
                    spec.isThreshold() ? spec.compareValue() : null);
        }
    }

    /** Hazırlık: işe özel anahtar ve sertifika üretilir, devre derlenir. */
    record Prepare(String jobId, int partyId, int parties, String protocol, Query query, boolean inputCheck, long deadline) {}

    /** Çalıştırma: bu kurumun tarafı, kendi girdisi ve maskesiyle. */
    record Run(String jobId, int partyId, int parties, int reconstructionThreshold, String protocol, Query query, BigInteger input,
               BigInteger denominator, boolean inputCheck, List<BigInteger> salts, List<List<String>> commitments, BigInteger mask,
               List<String> hosts, Map<Integer, String> certs, int basePort, long deadline) {}

    /** İşe özel sertifikayı (PEM) döner. */
    String prepare(Prepare request, Duration timeout);

    /** Maskeli sonucu döner (sonuç + bütün maskeler); sonucu açmayan taraf için null. */
    String run(Run request, Duration timeout);

    /** İşin sürecini öldürür ve anahtarlarını siler; motora ulaşılamazsa false. */
    boolean abort(String jobId);
}
