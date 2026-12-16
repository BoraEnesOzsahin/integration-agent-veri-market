package com.ayrotek.agent.service;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Kurumun yayını: yayındaki taahhütler ve sorgu anındaki güncellik kararı tek yerde.
 *
 * Yayında değeri değişmeyen sütunun taahhüdü korunur, değişenin yeni tuzla yenilenir; platform bütün taahhütler aynıysa
 * yeni sürüm açmaz. Sorguda her yol (tek kurum, iki kurum, Shamir) aynı kararı sorar: kurumun bu veri setinde yayınladığı
 * taahhüt saklanan taahhüt olmalı (değilse yayın eskimiş) ve saklanan değer bugünkü değerle aynı olmalı (değilse veri
 * yayından sonra değişmiş). Tüketici her zaman yayınlanmış veri hakkında cevap alır; değilse kurum yeniden yayın yapar.
 */
@Service
public class PublicationService {

    /** Poseidon taahhüdü (BN254) ve koşul devresi bu aralıktaki değerleri kapsar; dışındaki sütun taahhüt edilmez. */
    static final BigInteger PROVABLE_LIMIT = BigInteger.ONE.shiftLeft(63);

    public enum Verdict {
        /** Bu veri setinde bu sütun için yayınlanmış taahhüt yok. */
        NOT_PUBLISHED,
        /** Sütun bu yayından sonra başka bir yayınla yeniden taahhüt edildi. */
        STALE,
        /** Kurumun verisi yayından sonra değişti. */
        CHANGED
    }

    /** Sorgu, kurumun yayınlanmış verisiyle cevaplanamaz. HTTP 409; mesaj tüketiciye gider. */
    public static class NotPublishedDataException extends ResponseStatusException {
        private final Verdict verdict;
        private final String column;

        NotPublishedDataException(Verdict verdict, String institutionId, String column) {
            super(HttpStatus.CONFLICT, message(verdict, institutionId, column));
            this.verdict = verdict;
            this.column = column;
        }

        public Verdict verdict() {
            return verdict;
        }

        public String column() {
            return column;
        }

        private static String message(Verdict verdict, String institutionId, String column) {
            return switch (verdict) {
                case NOT_PUBLISHED -> institutionId + " '" + column + "' sütununu bu veri setinde yayınlamamış. Kurumun veri setini yeniden yayınlaması gerekir.";
                case STALE -> institutionId + " bu veri setindeki yayınını yenilemeli: '" + column + "' sütunu sonradan başka bir yayınla yeniden taahhüt edildi.";
                case CHANGED -> institutionId + " verisi ('" + column + "') yayından sonra değişmiş. Kurumun veri setini yeniden yayınlaması gerekir.";
            };
        }
    }

    private final CommitmentStore store;

    public PublicationService(CommitmentStore store) {
        this.store = store;
    }

    public static boolean isProvable(BigInteger value) {
        return value.compareTo(PROVABLE_LIMIT.negate()) >= 0 && value.compareTo(PROVABLE_LIMIT) < 0;
    }

    /**
     * Yayındaki taahhütler (sütun → taahhüt): değeri değişmeyen sütunun saklanan taahhüdü korunur, değişenin yenilenir.
     * Taahhüt edilebilir aralığın dışındaki sütun listelenmez.
     */
    public Map<String, String> publish(String institutionId, String tableName, Map<String, BigInteger> values) {
        Map<String, String> commitments = new LinkedHashMap<>();
        values.forEach((column, value) -> {
            if (!isProvable(value)) {
                return;
            }
            commitments.put(column, store.opening(institutionId, tableName, column)
                    .filter(o -> o.value().equals(value))
                    .map(CommitmentStore.Opening::commitment)
                    .orElseGet(() -> store.commit(institutionId, tableName, column, value)));
        });
        return commitments;
    }

    /**
     * Sorgudan önce: her sütunun bugünkü değeri (current) ve bu veri setinde yayınlanmış taahhüdü (published) saklanan
     * açılımla aynı olmalı. Açılımlar sütun sırasıyla döner (Shamir girdi kontrolünde tuzlar kullanılır); uymazsa
     * {@link NotPublishedDataException}.
     */
    public Map<String, CommitmentStore.Opening> requirePublished(String institutionId, String tableName, Map<String, BigInteger> current,
                                                                 Map<String, String> published) {
        Map<String, CommitmentStore.Opening> openings = new LinkedHashMap<>();
        for (var entry : current.entrySet()) {
            String column = entry.getKey();
            String publishedCommitment = published.get(column);
            CommitmentStore.Opening opening = store.opening(institutionId, tableName, column).orElse(null);
            if (publishedCommitment == null || publishedCommitment.isBlank() || opening == null) {
                throw new NotPublishedDataException(Verdict.NOT_PUBLISHED, institutionId, column);
            }
            if (!opening.commitment().equals(publishedCommitment)) {
                throw new NotPublishedDataException(Verdict.STALE, institutionId, column);
            }
            if (!opening.value().equals(entry.getValue())) {
                throw new NotPublishedDataException(Verdict.CHANGED, institutionId, column);
            }
            openings.put(column, opening);
        }
        return openings;
    }
}
