package com.ayrotek.agent.manager.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;

/**
 * Kurumun yanındaki ajan. Paylaşım dosyasının ve sonuç imza anahtarının sahibi ajandır: yönetici paylaşılan veri setlerini
 * ajandan öğrenir ve koordinatöre kaydettiği anahtarın ajanın sonuçları imzaladığı anahtar olduğunu her kayıt ve nabızdan önce
 * denetler. Anahtarlar ayrışırsa yönetici onaylanan anahtarla doğrulanamayacak sonuçlar üretilmesine aracı olmaz.
 */
@Component
public class LocalAgent {

    private static final String DATASET = "^[a-z0-9_]+$";

    /** Ajanın bildirdiği kimlik: kurum, sonuç imza anahtarı (hex) ve eşlenen veri seti anahtarları (sıralı). */
    public record View(String institutionId, String publicKeyHex, List<String> datasets) {

        /** Koordinatöre bildirilen biçim: virgülle ayrılmış, sıralı. */
        public String supportedDatasets() {
            return String.join(",", datasets);
        }
    }

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final ObjectMapper json = new ObjectMapper();
    /** Ajanın yalnızca 127.0.0.1'de açılan panel portu: kimlik ucu dışarıya açık ajan portunda yoktur. */
    private final String panelUrl;

    public LocalAgent(@Value("${node.agent-panel-url:http://127.0.0.1:8094}") String panelUrl) {
        this.panelUrl = (panelUrl == null || panelUrl.isBlank() ? "http://127.0.0.1:8094" : panelUrl).replaceAll("/+$", "");
    }

    /** Ajana ulaşılamazsa veya yanıt bozuksa boş. */
    public Optional<View> view() {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(panelUrl + "/api/v1/panel/node-identity"))
                    .timeout(Duration.ofSeconds(3)).GET().build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                return Optional.empty();
            }
            JsonNode root = json.readTree(resp.body());
            String id = root.path("institutionId").asText("");
            String key = root.path("publicKeyHex").asText("");
            if (id.isBlank() || !key.matches("^[0-9a-fA-F]+$")) {
                return Optional.empty();
            }
            TreeSet<String> datasets = new TreeSet<>();
            root.path("datasets").forEach(d -> {
                if (d.asText().matches(DATASET)) {
                    datasets.add(d.asText());
                }
            });
            return Optional.of(new View(id, key.toLowerCase(), new ArrayList<>(datasets)));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    /**
     * Ajan bu yöneticinin kurumu mu ve sonuçları yöneticinin kaydettiği anahtarla mı imzalıyor; değilse nedeni.
     * Kurum kimlikleri büyük/küçük harf duyarsız karşılaştırılır (koordinatörde olduğu gibi).
     */
    public static Optional<String> mismatch(View agent, String nodeId, String managerPublicKeyHex) {
        if (!agent.institutionId().equalsIgnoreCase(nodeId)) {
            return Optional.of("Ajan başka bir kurum olarak çalışıyor (" + agent.institutionId() + "), yönetici " + nodeId
                    + ". NODE_ID ile AGENT_ID aynı olmalı.");
        }
        if (!agent.publicKeyHex().equalsIgnoreCase(managerPublicKeyHex)) {
            return Optional.of("Ajanın sonuç imza anahtarı yöneticinin kaydettiği anahtar değil; tüketici sonuçları doğrulayamaz. "
                    + "NODE_SIGNING_KEY_FILE ile AGENT_SIGNING_KEY_FILE aynı dosyayı göstermeli.");
        }
        return Optional.empty();
    }
}
