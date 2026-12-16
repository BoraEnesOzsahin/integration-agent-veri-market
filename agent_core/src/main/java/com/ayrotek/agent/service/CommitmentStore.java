package com.ayrotek.agent.service;

import java.math.BigInteger;
import java.util.Optional;

/**
 * Kurumun Poseidon taahhütlerinin saklandığı yer: üretimde aynı makinedeki kanıt servisi (zkp_anoncreds), testte bellek içi.
 * Taahhüt kurum, tablo ve sütun başına bir tanedir; yalnızca saklar ve üretir, ne zaman yenileneceğine
 * {@link PublicationService} karar verir.
 */
public interface CommitmentStore {

    /** Saklanan açılım: değer, tuz, taahhüt. */
    record Opening(BigInteger value, BigInteger salt, String commitment) {}

    /** Sütunun saklanan açılımı; hiç taahhüt edilmediyse boş. */
    Optional<Opening> opening(String institutionId, String tableName, String metric);

    /** Değeri yeni bir tuzla taahhüt eder, açılımı saklar ve taahhüdü döner. */
    String commit(String institutionId, String tableName, String metric, BigInteger value);
}
