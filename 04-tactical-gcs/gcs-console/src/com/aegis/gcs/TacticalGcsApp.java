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
     * Parses and validates CLI arguments into a structured configuration record.
     */
    static CliOptions parseArgs(String[] args) {
        String host = "127.0.0.1";
        int port = 9100;
        Path dbPath = Path.of("reports", "aegis_gcs_audit.db");
        Path schemaPath = Path.of("04-tactical-gcs", "gcs-console", "sql", "schema.sql");
        int count = 10;
        boolean countExplicit = false;
        boolean sendReset = false;
        long resetSeq = 1L;
        boolean help = false;

        for (int i = 0; i < args.length; i++) {
            if ("--host".equals(args[i]) && i + 1 < args.length) {
                host = args[++i];
            } else if ("--port".equals(args[i]) && i + 1 < args.length) {
                try {
                    port = Integer.parseInt(args[++i]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid --port value", e);
                }
                if (port < 1 || port > 65535) {
                    throw new IllegalArgumentException("Port out of range (1..65535): " + port);
                }
            } else if ("--db".equals(args[i]) && i + 1 < args.length) {
                dbPath = Path.of(args[++i]);
            } else if ("--count".equals(args[i]) && i + 1 < args.length) {
                try {
                    count = Integer.parseInt(args[++i]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid --count value", e);
                }
                if (count < 0) {
                    throw new IllegalArgumentException("Count must be >= 0: " + count);
                }
                countExplicit = true;
            } else if ("--send-reset".equals(args[i])) {
                sendReset = true;
            } else if ("--reset-seq".equals(args[i]) && i + 1 < args.length) {
                try {
                    resetSeq = Long.parseLong(args[++i]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid --reset-seq value", e);
                }
                if (resetSeq < 0L || resetSeq > 0xFFFFFFFFL) {
                    throw new IllegalArgumentException("Reset seq out of uint32 range: " + resetSeq);
                }
            } else if ("--help".equals(args[i]) || "-h".equals(args[i])) {
                help = true;
            } else {
                throw new IllegalArgumentException("Unknown or incomplete argument: " + args[i]);
            }
        }
        int ingestCount = (sendReset && !countExplicit) ? 0 : count;
        return new CliOptions(host, port, dbPath, schemaPath, ingestCount, sendReset, resetSeq, help);
    }

    record CliOptions(
            String host,
            int port,
            Path dbPath,
            Path schemaPath,
            int ingestCount,
            boolean sendReset,
            long resetSeq,
            boolean help) {
    }

    /**
     * Launches the GCS console client against a running C17 {@code aegis_tmtc_daemon}.
     *
     * @param args optional flags: {@code --host}, {@code --port}, {@code --db},
     *             {@code --count}, {@code --send-reset}, {@code --reset-seq}
     */
    public static void main(String[] args) {
        final CliOptions opts;
        try {
            opts = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("[AEGIS-GCS] Argument error: " + e.getMessage());
            System.exit(1);
            return;
        }
        if (opts.help()) {
            System.out.println("Usage: TacticalGcsApp [--host HOST] [--port PORT] "
                    + "[--db PATH] [--count N] [--send-reset] [--reset-seq SEQ]");
            return;
        }

        try (TelemetryAuditDao dao = new SqliteCliAuditDao(opts.dbPath(), opts.schemaPath());
                GcsTelemetryService service = new GcsTelemetryService(dao)) {
            if (opts.ingestCount() > 0) {
                dao.initializeSchema();
                int ingested = service.ingestSession(opts.host(), opts.port(), opts.ingestCount());
                List<String> dtcs = dao.listDtcEvents();
                System.out.printf(
                        "[AEGIS-GCS] Ingested=%d frames | TotalDB=%d | DTCs=%d%n",
                        ingested, dao.countTelemetryFrames(), dtcs.size());
            }
            if (opts.sendReset()) {
                service.sendResetCommand(opts.host(), opts.port(), opts.resetSeq());
                System.out.printf(
                        "[AEGIS-GCS] Dispatched TC_RESET (seq=%d) to %s:%d%n",
                        opts.resetSeq(), opts.host(), opts.port());
            }
        } catch (IOException e) {
            System.err.println("[AEGIS-GCS] Operational error: " + e.getMessage());
            System.exit(1);
        }
    }
}
