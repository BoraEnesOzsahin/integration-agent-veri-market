package com.ayrotek.agent.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigInteger;
import java.sql.SQLException;

/** Kurum veritabanından okuma. */
@Component
public class DatabaseInstitutionData implements InstitutionData {

    private final AgentDatabaseService databaseService;
    private final String institutionId;

    public DatabaseInstitutionData(AgentDatabaseService databaseService, @Value("${agent.institution-id}") String institutionId) {
        this.databaseService = databaseService;
        this.institutionId = institutionId;
    }

    @Override
    public void requireConnected() {
        if (!databaseService.isDbConnected()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Kurum veritabanına bağlanılamadı.");
        }
    }

    @Override
    public BigInteger value(String tableName, String column) {
        try {
            BigInteger value = databaseService.queryLocalDatabaseMetric(tableName, column, institutionId);
            if (value == null) {
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Kurum veritabanına bağlanılamadı.");
            }
            return value;
        } catch (SQLException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Veritabanı Şema Hatası: '" + column + "' sütunu veya '" + tableName
                    + "' tablosu " + institutionId + " kurumunda yok. [" + e.getMessage() + "]");
        }
    }
}
