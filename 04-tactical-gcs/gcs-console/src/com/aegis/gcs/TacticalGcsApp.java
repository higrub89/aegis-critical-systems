package com.aegis.gcs;

import com.aegis.gcs.dao.SqliteCliAuditDao;
import com.aegis.gcs.dao.TelemetryAuditDao;
import com.aegis.gcs.service.GcsTelemetryService;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * CLI Entry point for the AEGIS Tactical Ground Control Station (Java 21 LTS).
 */
public final class TacticalGcsApp {

    private TacticalGcsApp() {
    }

    /**
     * Launches the GCS console client against a running C17 {@code aegis_tmtc_daemon}.
     *
     * @param args optional flags: {@code --host}, {@code --port}, {@code --db},
     *             {@code --count}, {@code --send-reset}, {@code --reset-seq}
     */
    public static void main(String[] args) {
        String host = "127.0.0.1";
        int port = 9100;
        Path dbPath = Path.of("reports", "aegis_gcs_audit.db");
        Path schemaPath = Path.of("04-tactical-gcs", "gcs-console", "sql", "schema.sql");
        int count = 10;
        boolean countExplicit = false;
        boolean sendReset = false;
        long resetSeq = 1L;

        for (int i = 0; i < args.length; i++) {
            if ("--host".equals(args[i]) && i + 1 < args.length) {
                host = args[++i];
            } else if ("--port".equals(args[i]) && i + 1 < args.length) {
                port = Integer.parseInt(args[++i]);
            } else if ("--db".equals(args[i]) && i + 1 < args.length) {
                dbPath = Path.of(args[++i]);
            } else if ("--count".equals(args[i]) && i + 1 < args.length) {
                count = Integer.parseInt(args[++i]);
                countExplicit = true;
            } else if ("--send-reset".equals(args[i])) {
                sendReset = true;
            } else if ("--reset-seq".equals(args[i]) && i + 1 < args.length) {
                resetSeq = Long.parseLong(args[++i]);
            } else if ("--help".equals(args[i]) || "-h".equals(args[i])) {
                System.out.println("Usage: TacticalGcsApp [--host HOST] [--port PORT] "
                        + "[--db PATH] [--count N] [--send-reset] [--reset-seq SEQ]");
                return;
            }
        }

        int ingestCount = (sendReset && !countExplicit) ? 0 : count;

        try (TelemetryAuditDao dao = new SqliteCliAuditDao(dbPath, schemaPath);
                GcsTelemetryService service = new GcsTelemetryService(dao)) {
            if (ingestCount > 0) {
                dao.initializeSchema();
                int ingested = service.ingestSession(host, port, ingestCount);
                List<String> dtcs = dao.listDtcEvents();
                System.out.printf(
                        "[AEGIS-GCS] Ingested=%d frames | TotalDB=%d | DTCs=%d%n",
                        ingested, dao.countTelemetryFrames(), dtcs.size());
            }
            if (sendReset) {
                service.sendResetCommand(host, port, resetSeq);
                System.out.printf(
                        "[AEGIS-GCS] Dispatched TC_RESET (seq=%d) to %s:%d%n",
                        resetSeq, host, port);
            }
        } catch (IOException e) {
            System.err.println("[AEGIS-GCS] Operational error: " + e.getMessage());
            System.exit(1);
        }
    }
}
