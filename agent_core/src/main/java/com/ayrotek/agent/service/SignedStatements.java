package com.ayrotek.agent.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Ajanın okuduğu (koordinatörün imzaladığı) ve imzaladığı bildirimlerin tek sahibi. Alanlar '|' ile birleşir; hiçbir alan
 * '|' içeremez. Koordinatörün bildirimleri ve Query-to-Crypto'nun planı türü ve sürümüyle başlar (job1, run1, abort1,
 * plan1): bir türün imzası başka bir tür olarak kabul edilmez. Biçimler ../signed-statements/signed-statements.json ortak vektörleriyle sınanır; koordinatör,
 * yönetici ve tarayıcı aynı dizgeleri üretir. Okuma hataları IllegalArgumentException verir.
 */
public final class SignedStatements {

    public static final String JOB = "job1";
    public static final String RUN = "run1";
    public static final String ABORT = "abort1";
    public static final String ATTESTATION = "v5";
    public static final String PLAN = "plan1";

    private SignedStatements() {}

    /** Query-to-Crypto planının anlam alanları; doğrulaması {@link QueryPlan}'dadır. */
    public record Plan(String semanticsVersion, String protocol, int parties, int reconstructionThreshold, boolean inputCheck,
                       String datasetName, String targetMetric, String denominatorMetric, String operation, String outputMode,
                       String comparator, String thresholdValue, String compareValue) {}

    /** plan1|sürüm|protokol|n|t|girdi kontrolü (1/0)|veri seti|sütun|payda|işlem|çıktı|karşılaştırma|eşik değeri|karşılaştırma değeri */
    public static Plan parsePlan(String statement) {
        String[] f = split(statement, 14, PLAN);
        if (!f[3].matches("\\d{1,3}") || !f[4].matches("\\d{1,3}")) {
            throw new IllegalArgumentException("Plan bildiriminde geçersiz taraf sayısı veya eşik.");
        }
        if (!f[5].equals("0") && !f[5].equals("1")) {
            throw new IllegalArgumentException("Plan bildirimindeki girdi kontrolü alanı bozuk.");
        }
        return new Plan(f[1], f[2], Integer.parseInt(f[3]), Integer.parseInt(f[4]), f[5].equals("1"), f[6], f[7], f[8], f[9], f[10],
                f[11], f[12], f[13]);
    }

    /** İş bildiriminin içeriği. commitments boşsa girdi kontrolü yoktur. */
    public record Job(String jobId, int reconstructionThreshold, int parties, long deadline, Map<Integer, String> peers,
                      String commitments) {}

    /** job1|iş|eşik|n|bitiş|1=url,2=url|1=C[/C],2=C[/C] */
    public static Job parseJob(String manifest) {
        String[] f = split(manifest, 7, JOB);
        int t = Integer.parseInt(f[2]);
        int n = Integer.parseInt(f[3]);
        long deadline = Long.parseLong(f[4]);
        if (n < 1 || t < 1 || t > n) {
            throw new IllegalArgumentException("İş bildiriminde geçersiz eşik veya taraf sayısı.");
        }
        Map<Integer, String> peers = new HashMap<>();
        for (String kv : f[5].split(",")) {
            String[] part = kv.split("=", 2);
            if (part.length != 2 || part[1].isEmpty() || peers.put(Integer.parseInt(part[0]), part[1]) != null) {
                throw new IllegalArgumentException("İş bildirimindeki taraf adresleri bozuk.");
            }
        }
        if (!f[6].isEmpty()) {
            parseCommitments(f[6], n, f[6].split(",")[0].split("=", 2)[1].split("/", -1).length);
        }
        return new Job(f[1], t, n, deadline, Map.copyOf(peers), f[6]);
    }

    /** "1=C[/C],2=..." → taraf sırasıyla taahhütler. Her taraf ve her sütun için ondalık bir taahhüt olmalıdır. */
    public static List<List<String>> parseCommitments(String field, int parties, int columns) {
        Map<Integer, List<String>> byParty = new HashMap<>();
        for (String kv : field.split(",")) {
            String[] part = kv.split("=", 2);
            List<String> values = List.of(part.length == 2 ? part[1].split("/", -1) : new String[0]);
            if (part.length != 2 || values.size() != columns || values.stream().anyMatch(v -> !v.matches("\\d{1,80}"))) {
                throw new IllegalArgumentException("İş bildirimindeki taahhüt listesi bozuk.");
            }
            byParty.put(Integer.parseInt(part[0]), values);
        }
        List<List<String>> ordered = new ArrayList<>();
        for (int i = 1; i <= parties; i++) {
            if (!byParty.containsKey(i)) {
                throw new IllegalArgumentException("İş bildiriminde taraf " + i + " için taahhüt yok.");
            }
            ordered.add(byParty.get(i));
        }
        return ordered;
    }

    /** Çalışma bildirimi: run1|iş|protokol|eşik|basePort|sha256(tüketiciAnahtarı)|1=sha256(sertifika),2=... */
    public static String run(String jobId, String engineProtocol, int reconstructionThreshold, int basePort, String consumerPublicKey,
                             Map<Integer, String> certs) {
        StringBuilder certField = new StringBuilder();
        new TreeMap<>(certs).forEach((party, pem) -> {
            if (certField.length() > 0) certField.append(',');
            certField.append(party).append('=').append(sha256Hex(pem));
        });
        return join(RUN, jobId, engineProtocol, String.valueOf(reconstructionThreshold), String.valueOf(basePort),
                sha256Hex(consumerPublicKey), certField.toString());
    }

    /** abort1|iş|geçerlilik → geçerlilik (epoch sn); başka bir işin iptali reddedilir. */
    public static long parseAbort(String manifest, String jobId) {
        String[] f = split(manifest, 3, ABORT);
        if (!f[1].equals(jobId)) {
            throw new IllegalArgumentException("İptal bildirimi başka bir işe ait.");
        }
        return Long.parseLong(f[2]);
    }

    /**
     * Sonuç bildirimi: v5|kurum|iş|taraf|planHash|sha256(tüketiciAnahtarı)|sha256(şifreliMaske)|maskeli sonuç|girdi kontrolü.
     * Sorgunun anlamı (n, t, protokol, sorgu, karşılaştırma değeri, sorgu anlamı sürümü) kurumun doğruladığı planın özetiyle imzalanır.
     */
    public static String attestation(String institution, String jobId, int partyId, String planHash, String consumerPublicKey,
                                     String encryptedMask, String maskedResult, String inputCheck) {
        return join(ATTESTATION, institution, jobId, String.valueOf(partyId), planHash, sha256Hex(consumerPublicKey),
                sha256Hex(encryptedMask), maskedResult, inputCheck);
    }

    /** Koşul kanıtı paketinin imzası: zkpproof|v1|kurum|iş|sha256(paket). */
    public static String zkpProof(String institution, String jobId, String proofPackage) {
        return join("zkpproof", "v1", institution, jobId, sha256Hex(proofPackage));
    }

    /** Sonuç bildirimindeki girdi kontrolü alanı: "poseidon:" + sha256(taahhüt alanı); girdi kontrolü yoksa boş. */
    public static String inputCheck(String commitmentsField) {
        return commitmentsField == null || commitmentsField.isEmpty() ? "" : "poseidon:" + sha256Hex(commitmentsField);
    }

    private static String[] split(String manifest, int fields, String tag) {
        String[] f = String.valueOf(manifest).split("\\|", -1);
        if (f.length != fields || !f[0].equals(tag)) {
            throw new IllegalArgumentException("Bildirim " + tag + " biçiminde değil.");
        }
        return f;
    }

    static String join(String... fields) {
        for (String f : fields) {
            if (f == null) {
                throw new IllegalArgumentException("İmzalı bildirimde boş (null) alan olamaz.");
            }
            if (f.indexOf('|') >= 0) {
                throw new IllegalArgumentException("İmzalı bildirim alanı '|' içeremez: " + f);
            }
        }
        return String.join("|", fields);
    }

    public static String sha256Hex(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(String.valueOf(text).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
