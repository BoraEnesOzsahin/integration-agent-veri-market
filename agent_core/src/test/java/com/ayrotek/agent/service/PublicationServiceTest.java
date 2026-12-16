package com.ayrotek.agent.service;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Yayın ve güncellik kararı: aynı değer aynı taahhüt, değişen değer yeni taahhüt; sorguda eski, değişmiş veya yayınlanmamış veri reddedilir. */
class PublicationServiceTest {

    /** Bellek içi taahhüt deposu: her yeni taahhüt farklı (yeni tuz). */
    static final class FakeStore implements CommitmentStore {
        final Map<String, Opening> openings = new HashMap<>();
        final AtomicInteger commits = new AtomicInteger();

        @Override
        public Optional<Opening> opening(String institutionId, String tableName, String metric) {
            return Optional.ofNullable(openings.get(institutionId + "/" + tableName + "/" + metric));
        }

        @Override
        public String commit(String institutionId, String tableName, String metric, BigInteger value) {
            int n = commits.incrementAndGet();
            String commitment = "C" + n;
            openings.put(institutionId + "/" + tableName + "/" + metric, new Opening(value, BigInteger.valueOf(1000 + n), commitment));
            return commitment;
        }
    }

    private final FakeStore store = new FakeStore();
    private final PublicationService publication = new PublicationService(store);

    private static Map<String, BigInteger> values(Object... kv) {
        Map<String, BigInteger> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], BigInteger.valueOf(((Number) kv[i + 1]).longValue()));
        }
        return m;
    }

    @Test
    void unchangedValuesKeepTheirCommitmentSoNoNewVersionOpens() {
        Map<String, String> first = publication.publish("K", "t", values("kar", 10, "gelir", 40));
        Map<String, String> again = publication.publish("K", "t", values("kar", 10, "gelir", 40));
        assertEquals(first, again, "aynı değerler aynı taahhütleri verir: platform yeni sürüm açmaz");
        assertEquals(2, store.commits.get());

        Map<String, String> changed = publication.publish("K", "t", values("kar", 11, "gelir", 40));
        assertNotEquals(first.get("kar"), changed.get("kar"), "değişen sütun yeni tuzla yeniden taahhüt edilir");
        assertEquals(first.get("gelir"), changed.get("gelir"), "değişmeyen sütun korunur");
    }

    @Test
    void valuesOutsideTheProvableRangeAreNotCommitted() {
        Map<String, BigInteger> v = new LinkedHashMap<>();
        v.put("kar", BigInteger.ONE.shiftLeft(63));
        v.put("gelir", BigInteger.valueOf(5));
        assertEquals(List.of("gelir"), List.copyOf(publication.publish("K", "t", v).keySet()));
    }

    @Test
    void freshPublishedDataIsAcceptedAndOpeningsReturned() {
        Map<String, String> published = publication.publish("K", "t", values("kar", 10, "gelir", 40));
        var openings = publication.requirePublished("K", "t", values("kar", 10, "gelir", 40), published);
        assertEquals(List.of("kar", "gelir"), List.copyOf(openings.keySet()));
        assertEquals(published.get("kar"), openings.get("kar").commitment());
    }

    @Test
    void changedDataIsRefused() {
        Map<String, String> published = publication.publish("K", "t", values("kar", 10));
        var e = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> publication.requirePublished("K", "t", values("kar", 12), published));
        assertEquals(PublicationService.Verdict.CHANGED, e.verdict());
        assertEquals(409, e.getStatusCode().value());
        assertTrue(e.getReason().contains("yayından sonra değişmiş"), e.getReason());
    }

    /** Aynı tablo başka bir veri setinde yeni değerle yayınlandı: bu veri setinin yayını eskidi (değer bugünküyle aynı olsa da). */
    @Test
    void stalePublicationIsRefusedEvenWhenTodaysValueMatchesTheStore() {
        Map<String, String> thisDataset = publication.publish("K", "t", values("kar", 10));
        publication.publish("K", "t", values("kar", 12)); // başka bir veri setinin yayını
        var e = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> publication.requirePublished("K", "t", values("kar", 12), thisDataset));
        assertEquals(PublicationService.Verdict.STALE, e.verdict());
        assertTrue(e.getReason().contains("yayınını yenilemeli"), e.getReason());
    }

    @Test
    void unpublishedColumnIsRefused() {
        Map<String, String> published = publication.publish("K", "t", values("kar", 10));
        var missingInDataset = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> publication.requirePublished("K", "t", values("kar", 10, "gelir", 40), published));
        assertEquals(PublicationService.Verdict.NOT_PUBLISHED, missingInDataset.verdict());
        assertEquals("gelir", missingInDataset.column());
        var neverCommitted = assertThrows(PublicationService.NotPublishedDataException.class,
                () -> publication.requirePublished("K", "baska", values("kar", 10), Map.of("kar", "C1")));
        assertEquals(PublicationService.Verdict.NOT_PUBLISHED, neverCommitted.verdict());
    }
}
