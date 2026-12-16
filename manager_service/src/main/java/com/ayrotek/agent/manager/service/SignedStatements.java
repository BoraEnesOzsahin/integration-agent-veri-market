package com.ayrotek.agent.manager.service;

/**
 * Düğümün kendi anahtarıyla imzaladığı bildirimler. Alanlar '|' ile birleşir; hiçbir alan '|' içeremez, yoksa alan
 * sınırları kayardı. Biçimler ../signed-statements/signed-statements.json ortak vektörleriyle sınanır; koordinatör aynı
 * dizgeyi kurup imzayı doğrular.
 */
public final class SignedStatements {

    private SignedStatements() {}

    /** node-register|v1|düğüm|kurum|ajanUrl|yöneticiUrl|veriSetleri|zaman */
    public static String nodeRegister(String nodeId, String institutionName, String agentUrl, String managerUrl, String supportedDatasets,
                                      long timestamp) {
        return join("node-register", "v1", nodeId, institutionName, agentUrl, managerUrl, supportedDatasets, String.valueOf(timestamp));
    }

    /** node-heartbeat|v1|düğüm|zaman */
    public static String nodeHeartbeat(String nodeId, long timestamp) {
        return join("node-heartbeat", "v1", nodeId, String.valueOf(timestamp));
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
}
