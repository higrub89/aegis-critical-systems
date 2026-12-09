package com.aegis.gcs.dto;

/**
 * Immutable Data Transfer Object representing a verified 32-byte AEGIS TM/TC frame.
 * Maps 1:1 to {@code t_aegis_tmtc_packet} from the C17 epoll TM/TC daemon.
 */
public record TelemetryFrameDto(
        int msgType,
        long seq,
        long packVoltageMv,
        int packCurrentMa,
        short maxCellTempDc,
        int contactorState,
        int faultMask,
        long timestampMs,
        int crc32c,
        int gwMode
) {
    /** TM Telemetry packet type ({@code AEGIS_MSG_TM_TELEMETRY}). */
    public static final int MSG_TM_TELEMETRY = 1;
    /** TC Safe-State command packet type ({@code AEGIS_MSG_TC_SAFE_STATE}). */
    public static final int MSG_TC_SAFE_STATE = 2;
    /** TC Reset command packet type ({@code AEGIS_MSG_TC_RESET}). */
    public static final int MSG_TC_RESET = 3;
    /** TM Command Ack packet type ({@code AEGIS_MSG_TM_ACK}). */
    public static final int MSG_TM_ACK = 4;

    /** Gateway INIT mode ({@code AEGIS_SHM_GW_INIT}). */
    public static final int GW_MODE_INIT = 0;
    /** Gateway OPERATIONAL mode ({@code AEGIS_SHM_GW_OPERATIONAL}). */
    public static final int GW_MODE_OPERATIONAL = 1;
    /** Gateway SAFE_STATE mode ({@code AEGIS_SHM_GW_SAFE_STATE}). */
    public static final int GW_MODE_SAFE_STATE = 2;

    /**
     * Convenience constructor defaulting {@code gwMode} to {@link #GW_MODE_OPERATIONAL}.
     */
    public TelemetryFrameDto(
            int msgType,
            long seq,
            long packVoltageMv,
            int packCurrentMa,
            short maxCellTempDc,
            int contactorState,
            int faultMask,
            long timestampMs,
            int crc32c) {
        this(msgType, seq, packVoltageMv, packCurrentMa, maxCellTempDc,
                contactorState, faultMask, timestampMs, crc32c, GW_MODE_OPERATIONAL);
    }

    /**
     * Returns true when an active fault bit or latched {@code SAFE_STATE} contactor opening is reported.
     *
     * @return true if fault mask is non-zero or gateway is in {@code SAFE_STATE} with open contactor
     */
    public boolean hasActiveHazard() {
        return faultMask != 0 || (contactorState == 0 && gwMode == GW_MODE_SAFE_STATE);
    }
}
