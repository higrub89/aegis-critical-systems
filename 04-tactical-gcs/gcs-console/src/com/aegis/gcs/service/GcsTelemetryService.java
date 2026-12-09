package com.aegis.gcs.service;

import com.aegis.gcs.dao.TelemetryAuditDao;
import com.aegis.gcs.dto.TelemetryFrameDto;
import com.aegis.gcs.protocol.Crc32cCodec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Service layer orchestrating non-blocking TCP TM/TC streaming, CRC-32C validation,
 * and SQL audit persistence using Java 21 {@link ExecutorService} and {@code try-with-resources}.
 */
public final class GcsTelemetryService implements AutoCloseable {

    private final TelemetryAuditDao auditDao;
    private final ExecutorService executor;

    /**
     * Creates a GCS telemetry service backed by {@code auditDao}.
     *
     * @param auditDao persistence DAO implementation
     */
    public GcsTelemetryService(TelemetryAuditDao auditDao) {
        this.auditDao = auditDao;
        this.executor = Executors.newVirtualThreadPerTaskExecutor();
    }

    /**
     * Connects to the C17 epoll TM/TC daemon, ingests up to {@code maxFrames} 32-byte packets,
     * verifies CRC-32C, persists telemetry/DTCs, and issues {@code TC_SAFE_STATE} if a hazard appears.
     *
     * @param host      TM/TC daemon host
     * @param port      TM/TC daemon TCP port
     * @param maxFrames maximum number of TM frames to ingest
     * @return count of verified and persisted frames
     * @throws IOException if socket or persistence operations fail
     */
    // @req SRS-GCS-003
    // @fault DTC-0x403
    // @hazard MIL-882E-CAT-III
    public int ingestSession(String host, int port, int maxFrames) throws IOException {
        Callable<Integer> worker = () -> {
            int ingested = 0;
            int consecutiveBadFrames = 0;
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 2000);
                socket.setSoTimeout(2000);

                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();
                byte[] wireBuf = new byte[Crc32cCodec.PACKET_SIZE];
                boolean safeStateDispatched = false;

                while (ingested < maxFrames) {
                    if (!readPacketExact(in, wireBuf)) {
                        break;
                    }
                    final TelemetryFrameDto frame;
                    try {
                        frame = Crc32cCodec.decodeAndVerify(wireBuf);
                    } catch (IllegalArgumentException badFrame) {
                        consecutiveBadFrames++;
                        System.err.println(
                                "[AEGIS-GCS] Discarded corrupted TM frame (DTC-0x401): "
                                        + badFrame.getMessage());
                        if (consecutiveBadFrames >= 16) {
                            throw new IOException(
                                    "Exceeded consecutive bad TM frame threshold (DTC-0x401)",
                                    badFrame);
                        }
                        continue;
                    }
                    consecutiveBadFrames = 0;
                    if (frame.msgType() != TelemetryFrameDto.MSG_TM_TELEMETRY) {
                        continue;
                    }

                    auditDao.saveFrameAndAudit(frame);
                    ingested++;

                    if (frame.hasActiveHazard()) {
                        if (!safeStateDispatched) {
                            byte[] safePkt = buildCommandPacket(
                                    TelemetryFrameDto.MSG_TC_SAFE_STATE,
                                    frame.seq() + 1L,
                                    frame.faultMask(),
                                    frame.timestampMs());
                            out.write(safePkt);
                            out.flush();
                            safeStateDispatched = true;
                        }
                    } else {
                        safeStateDispatched = false;
                    }
                }
            }
            return ingested;
        };

        return executeWorker(worker, "GCS telemetry ingestion");
    }

    /**
     * Dispatches a CRC-32C-verified {@code TC_RESET} telecommand to clear a latched
     * gateway {@code SAFE_STATE} while preserving anti-replay sequence state, and waits
     * for {@code AEGIS_MSG_TM_ACK} before closing the TCP socket.
     *
     * @param host TM/TC daemon host
     * @param port TM/TC daemon TCP port
     * @param seq  monotonic telecommand sequence number
     * @throws IOException if socket setup, transmission, or acknowledgment fails
     */
    // @req SRS-GCS-004
    // @fault DTC-0x404
    // @hazard MIL-882E-CAT-III
    public void sendResetCommand(String host, int port, long seq) throws IOException {
        Callable<Void> worker = () -> {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 2000);
                socket.setSoTimeout(2000);
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();
                byte[] resetPkt = buildCommandPacket(
                        TelemetryFrameDto.MSG_TC_RESET,
                        seq,
                        0,
                        System.currentTimeMillis() & 0xFFFFFFFFL);
                out.write(resetPkt);
                out.flush();

                byte[] rxBuf = new byte[Crc32cCodec.PACKET_SIZE];
                boolean acked = false;
                for (int attempt = 0; attempt < 64; attempt++) {
                    if (!readPacketExact(in, rxBuf)) {
                        break;
                    }
                    try {
                        TelemetryFrameDto pkt = Crc32cCodec.decodeAndVerify(rxBuf);
                        if (pkt.msgType() == TelemetryFrameDto.MSG_TM_ACK && pkt.seq() == seq) {
                            acked = true;
                            break;
                        }
                    } catch (IllegalArgumentException ignored) {
                        // Ignore spurious corrupted broadcast while awaiting ACK
                    }
                }
                if (!acked) {
                    throw new IOException("Missing TM_ACK for TC_RESET seq=" + seq + " (DTC-0x404)");
                }
                socket.shutdownOutput();
            }
            return null;
        };
        executeWorker(worker, "GCS TC_RESET dispatch");
    }

    private static boolean readPacketExact(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) {
                if (off == 0) {
                    return false;
                }
                throw new IOException(
                        "Truncated TM frame (" + off + "/" + buf.length + " bytes, DTC-0x403)");
            }
            off += n;
        }
        return true;
    }

    private static byte[] buildCommandPacket(int msgType, long seq, int faultMask, long timestampMs) {
        TelemetryFrameDto cmd = new TelemetryFrameDto(
                msgType, seq, 0L, 0, (short) 0, 0, faultMask, timestampMs, 0);
        return Crc32cCodec.encode(cmd);
    }

    private <T> T executeWorker(Callable<T> worker, String opName) throws IOException {
        Future<T> future = executor.submit(worker);
        try {
            return future.get();
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new IOException(opName + " interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof IOException ioEx) {
                throw ioEx;
            }
            throw new IOException(opName + " failed: " + cause.getMessage(), cause);
        }
    }

    @Override
    public void close() {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS)) {
                executor.shutdownNow();
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
