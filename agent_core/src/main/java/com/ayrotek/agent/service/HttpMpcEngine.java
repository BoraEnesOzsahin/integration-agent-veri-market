package com.ayrotek.agent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** MP-SPDZ köprüsüne HTTP: yalnızca bu ajan çağırır, motor dışarıya açılmaz. */
@Component
public class HttpMpcEngine implements MpcEngine {

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ObjectMapper json = new ObjectMapper();
    private final String engineUrl;

    public HttpMpcEngine(@Value("${agent.mpc.engine-url:http://localhost:50051}") String engineUrl) {
        this.engineUrl = engineUrl.replaceAll("/+$", "");
    }

    @Override
    public String prepare(Prepare r, Duration timeout) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("jobId", r.jobId());
        body.put("partyId", r.partyId() - 1); // MP-SPDZ tarafları 0'dan başlar
        body.put("numParties", r.parties());
        body.put("protocol", r.protocol());
        putQuery(body, r.query());
        body.put("inputCheck", r.inputCheck());
        body.put("deadline", r.deadline());
        return call("/api/v1/mpc/party-prepare", body, timeout).path("certPem").asText();
    }

    @Override
    public String run(Run r, Duration timeout) {
        Map<String, String> certs = new LinkedHashMap<>();
        r.certs().forEach((party, pem) -> certs.put(String.valueOf(party - 1), pem));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("jobId", r.jobId());
        body.put("partyId", r.partyId() - 1);
        body.put("numParties", r.parties());
        body.put("threshold", r.reconstructionThreshold());
        body.put("protocol", r.protocol());
        putQuery(body, r.query());
        body.put("input", r.input().toString());
        body.put("denominator", r.denominator().toString());
        body.put("inputCheck", r.inputCheck());
        body.put("salts", r.salts().stream().map(BigInteger::toString).toList());
        body.put("commitments", r.commitments());
        body.put("mask", r.mask().toString());
        body.put("hosts", r.hosts());
        body.put("certs", certs);
        body.put("basePort", r.basePort());
        body.put("deadline", r.deadline());
        JsonNode result = call("/api/v1/mpc/party-run", body, timeout);
        return result.path("maskedResult").isNull() ? null : result.path("maskedResult").asText(null);
    }

    @Override
    public boolean abort(String jobId) {
        try {
            call("/api/v1/mpc/party-abort", Map.of("jobId", jobId), Duration.ofSeconds(10));
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static void putQuery(Map<String, Object> body, Query q) {
        body.put("operation", q.operation());
        body.put("outputMode", q.outputMode());
        if (q.compareValue() != null) {
            body.put("comparator", q.comparator());
            body.put("compareValue", q.compareValue());
        }
    }

    private JsonNode call(String path, Map<String, Object> body, Duration timeout) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(engineUrl + path))
                    .timeout(timeout.isZero() || timeout.isNegative() ? Duration.ofSeconds(1) : timeout)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() == 409) {
                throw new ResponseStatusException(HttpStatus.CONFLICT,
                        json.readTree(resp.body()).path("error").asText("Girdi kontrolü başarısız; sonuç açılmadı."));
            }
            if (resp.statusCode() != 200) {
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "MP-SPDZ motoru hata döndü (HTTP " + resp.statusCode() + "): " + resp.body());
            }
            return json.readTree(resp.body());
        } catch (ResponseStatusException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("MP-SPDZ çağrısı kesildi.", e);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "MP-SPDZ motoruna ulaşılamadı (" + engineUrl + "): " + e.getMessage());
        }
    }
}
