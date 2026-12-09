package com.aegis.gcs.dao;

import com.aegis.gcs.dto.TelemetryFrameDto;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/**
 * SQLite-backed {@link TelemetryAuditDao} using strict {@code sqlite3} parameterized statements
 * and deterministic {@code try-with-resources} process lifecycle.
 */
public final class SqliteCliAuditDao implements TelemetryAuditDao {

    private static final Pattern SAFE_TOKEN = Pattern.compile("^[0-9A-Za-z_-]{1,32}$");

    private final Path dbPath;
    private final Path schemaPath;

    /**
     * Constructs a DAO targeting {@code dbPath} initialized from {@code schemaPath}.
     *
     * @param dbPath     SQLite database file path
     * @param schemaPath SQL DDL schema file path
     */
    public SqliteCliAuditDao(Path dbPath, Path schemaPath) {
        Objects.requireNonNull(dbPath, "dbPath must not be null");
        Objects.requireNonNull(schemaPath, "schemaPath must not be null");
        Path normalized = dbPath.toAbsolutePath().normalize();
        if (!normalized.toString().startsWith("/")) {
            throw new IllegalArgumentException("dbPath must resolve to an absolute POSIX path");
        }
        this.dbPath = normalized;
        this.schemaPath = schemaPath;
    }

    @Override
    public void initializeSchema() throws IOException {
        Path parent = dbPath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String ddl = Files.readString(schemaPath, StandardCharsets.UTF_8);
        executeSql(ddl);
    }

    // @req SRS-GCS-003
    // @fault DTC-0x403
    // @hazard MIL-882E-CAT-III
    @Override
    public synchronized void saveFrameAndAudit(TelemetryFrameDto frame) throws IOException {
        Objects.requireNonNull(frame, "frame must not be null");
        String crcHex = String.format("%08X", frame.crc32c());
        validateToken(crcHex);

        StringBuilder sql = new StringBuilder(640);
        sql.append("BEGIN IMMEDIATE;\n");
        sql.append(".parameter init\n");
        sql.append(".parameter set :seq ").append(frame.seq()).append('\n');
        sql.append(".parameter set :msg_type ").append(frame.msgType()).append('\n');
        sql.append(".parameter set :volt ").append(frame.packVoltageMv()).append('\n');
        sql.append(".parameter set :curr ").append(frame.packCurrentMa()).append('\n');
        sql.append(".parameter set :temp ").append(frame.maxCellTempDc()).append('\n');
        sql.append(".parameter set :cont ").append(frame.contactorState()).append('\n');
        sql.append(".parameter set :fmask ").append(frame.faultMask()).append('\n');
        sql.append(".parameter set :ts ").append(frame.timestampMs()).append('\n');
        sql.append(".parameter set :crc \"'").append(crcHex).append("'\"\n");
        sql.append(
                "INSERT INTO telemetry_audit "
                        + "(seq, msg_type, pack_voltage_mv, pack_current_ma, cell_temp_dc, "
                        + "contactor_state, fault_mask, timestamp_ms, crc32c_hex) "
                        + "VALUES (:seq, :msg_type, :volt, :curr, :temp, :cont, :fmask, :ts, :crc);\n");

        if (frame.hasActiveHazard()) {
            List<String> dtcCodes = resolveDtcCodes(frame);
            String severity = (frame.contactorState() == 0) ? "MIL-882E-CAT-I" : "MIL-882E-CAT-II";
            validateToken(severity);
            sql.append("CREATE TEMP TABLE IF NOT EXISTS _aegis_last_tel (id INTEGER);\n");
            sql.append("DELETE FROM _aegis_last_tel;\n");
            sql.append("INSERT INTO _aegis_last_tel (id) VALUES (last_insert_rowid());\n");
            sql.append(".parameter set :sev \"'").append(severity).append("'\"\n");
            for (String dtcCode : dtcCodes) {
                validateToken(dtcCode);
                sql.append(".parameter set :dtc \"'").append(dtcCode).append("'\"\n");
                sql.append(
                        "INSERT INTO dtc_events "
                                + "(telemetry_id, telemetry_seq, dtc_code, severity, fault_mask, contactor_state) "
                                + "VALUES ((SELECT id FROM _aegis_last_tel LIMIT 1), "
                                + ":seq, :dtc, :sev, :fmask, :cont);\n");
            }
        }

        sql.append("COMMIT;\n");
        executeSql(sql.toString());
    }

    @Override
    public synchronized long countTelemetryFrames() throws IOException {
        List<String> rows = executeSql("SELECT COUNT(*) FROM telemetry_audit;\n");
        if (rows.isEmpty()) {
            return 0L;
        }
        return Long.parseLong(rows.get(0).trim());
    }

    @Override
    public synchronized List<String> listDtcEvents() throws IOException {
        return executeSql(
                "SELECT telemetry_seq || '|' || dtc_code || '|' || severity "
                        + "FROM dtc_events ORDER BY id ASC;\n");
    }

    @Override
    public void close() {
        // Each SQL batch closes its sqlite3 process deterministically via try-with-resources.
    }

    private static List<String> resolveDtcCodes(TelemetryFrameDto frame) {
        List<String> codes = new ArrayList<>(3);
        if ((frame.faultMask() & 0x01) != 0) {
            codes.add("DTC-0x202");
        }
        if ((frame.faultMask() & 0x02) != 0) {
            codes.add("DTC-0x201");
        }
        if ((frame.faultMask() & 0x04) != 0) {
            codes.add("DTC-0x302");
        }
        if (codes.isEmpty() && frame.gwMode() == TelemetryFrameDto.GW_MODE_SAFE_STATE) {
            codes.add("DTC-0x104");
        }
        return codes;
    }

    private static void validateToken(String token) throws IOException {
        if (token == null || !SAFE_TOKEN.matcher(token).matches()) {
            throw new IOException("Rejected invalid SQL token");
        }
    }

    private List<String> executeSql(String sqlScript) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("sqlite3", "-batch", dbPath.toString());
        pb.redirectErrorStream(false);
        Process proc = pb.start();

        List<String> outputLines = new ArrayList<>();
        AtomicReference<String> stderrRef = new AtomicReference<>("");

        try {
            Thread errDrainer = Thread.ofVirtual().start(() -> {
                StringBuilder errBuf = new StringBuilder();
                try (BufferedReader stderr = new BufferedReader(
                        new InputStreamReader(proc.getErrorStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = stderr.readLine()) != null) {
                        errBuf.append(line).append('\n');
                    }
                } catch (IOException ignored) {
                    // Best-effort stderr drain before process teardown
                }
                stderrRef.set(errBuf.toString());
            });

            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(proc.getOutputStream(), StandardCharsets.UTF_8))) {
                writer.write(".timeout 5000\nPRAGMA foreign_keys = ON;\n");
                writer.write(sqlScript);
                writer.flush();
            }

            try (BufferedReader stdout = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = stdout.readLine()) != null) {
                    if (!line.isEmpty()) {
                        outputLines.add(line);
                    }
                }
            }

            errDrainer.join(5000);
            if (!proc.waitFor(5, TimeUnit.SECONDS)) {
                proc.destroyForcibly();
                throw new IOException("sqlite3 timed out after 5s");
            }
            int exitCode = proc.exitValue();
            if (exitCode != 0) {
                throw new IOException("sqlite3 exited with code " + exitCode + ": " + stderrRef.get());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted waiting for sqlite3", e);
        } finally {
            if (proc.isAlive()) {
                proc.destroyForcibly();
            }
        }

        return outputLines;
    }
}
