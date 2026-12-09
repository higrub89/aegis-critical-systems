//! Unit and RFC 4231 test suite for `aegis-parser`.

use crate::hmac::{constant_time_eq_32, hmac_sha256, Sha256};
use crate::parser::{
    compute_frame_hmac, parse_and_authenticate_frame, AegisFrameCtx, CanFdFrame,
    AEGIS_DTC_AUTH_FAILURE, AEGIS_DTC_NONE, AEGIS_DTC_PAYLOAD_BOUNDS, AEGIS_STATUS_AUTH_OK,
    AEGIS_STATUS_PARSED_OK,
};

fn make_ctx() -> AegisFrameCtx {
    AegisFrameCtx {
        raw_frame: CanFdFrame {
            can_id: 0x120,
            len: 12,
            flags: 0x01,
            res0: 0,
            res1: 0,
            data: [0u8; 64],
        },
        rx_timestamp_ns: 1_000_000,
        auth_timestamp_ns: 0,
        seq_counter: 42,
        status_flags: 0,
        dtc_code: 0,
        hmac_tag: [0u8; 32],
    }
}

#[test]
fn rfc_4231_hmac_sha256_test_vectors() {
    // Test Case 1: 20-byte key
    let key1 = [0x0bu8; 20];
    let msg1 = b"Hi There";
    let expected1: [u8; 32] = [
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1,
        0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32,
        0xcf, 0xf7,
    ];

    let mut sha = Sha256::new();
    sha.update(b"abc");
    let abc = sha.finalize();
    assert_eq!(abc[0], 0xba);
    assert_eq!(abc[31], 0xad);

    assert!(constant_time_eq_32(&hmac_sha256(&key1, msg1), &expected1));

    // Test Case 2: "Jefe"
    let expected2: [u8; 32] = [
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75,
        0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec,
        0x38, 0x43,
    ];
    assert!(constant_time_eq_32(
        &hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        &expected2
    ));

    // Test Case 6: 131-byte key (> 64B, exercises SHA-256 key hashing)
    let key6 = [0xaau8; 131];
    let msg6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let expected6: [u8; 32] = [
        0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7,
        0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3,
        0x7f, 0x54,
    ];
    assert!(constant_time_eq_32(&hmac_sha256(&key6, msg6), &expected6));

    // Test Case 7: 131-byte key + 152-byte message (exercises multi-block & padding)
    let msg7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let expected7: [u8; 32] = [
        0x9b, 0x09, 0xff, 0xa7, 0x1b, 0x94, 0x2f, 0xcb, 0x27, 0x63, 0x5f, 0xbc, 0xd5, 0xb0, 0xe9,
        0x44, 0xbf, 0xdc, 0x63, 0x64, 0x4f, 0x07, 0x13, 0x93, 0x8a, 0x7f, 0x51, 0x53, 0x5c, 0x3a,
        0x35, 0xe2,
    ];
    assert!(constant_time_eq_32(&hmac_sha256(&key6, msg7), &expected7));
}

#[test]
#[allow(unsafe_code)]
fn ffi_rejects_oversized_key_on_compute_hmac() {
    let mut ctx = make_ctx();
    let big_key = [0x11u8; 4097];
    // SAFETY: valid aligned stack pointers for bounded test call.
    let rc =
        unsafe { crate::aegis_rust_compute_hmac(&raw mut ctx, big_key.as_ptr(), big_key.len()) };
    assert_eq!(rc, -22);
}

#[test]
fn parser_accepts_authenticated_telemetry_and_rejects_tampering() {
    let key = b"AEGIS_HV_BMS_SHARED_SECRET_2026";
    let mut ctx = make_ctx();

    // Pack: 400_000 mV (0x0006_1A80), -12_500 mA (0xFFFF_CF2C), 32.5 C (325), contactor=2, fault=0
    ctx.raw_frame.data[..4].copy_from_slice(&400_000u32.to_le_bytes());
    ctx.raw_frame.data[4..8].copy_from_slice(&(-12_500i32).to_le_bytes());
    ctx.raw_frame.data[8..10].copy_from_slice(&325i16.to_le_bytes());
    ctx.raw_frame.data[10] = 2;
    ctx.raw_frame.data[11] = 0;

    let tag_res = compute_frame_hmac(&ctx, key);
    assert!(tag_res.is_ok());
    if let Ok(tag) = tag_res {
        ctx.hmac_tag = tag;
    }

    let parsed = parse_and_authenticate_frame(&mut ctx, key);
    assert!(parsed.is_ok());
    if let Ok(tel) = parsed {
        assert_eq!(tel.pack_voltage_mv, 400_000);
        assert_eq!(tel.pack_current_ma, -12_500);
        assert_eq!(tel.max_cell_temp_dc, 325);
        assert_eq!(tel.contactor_state, 2);
        assert_eq!(tel.fault_mask, 0);
    }
    assert_eq!(ctx.dtc_code, AEGIS_DTC_NONE);
    assert_ne!(ctx.status_flags & AEGIS_STATUS_AUTH_OK, 0);
    assert_ne!(ctx.status_flags & AEGIS_STATUS_PARSED_OK, 0);

    // Tamper 1 bit in payload -> must reject with AEGIS_DTC_AUTH_FAILURE
    ctx.raw_frame.data[0] ^= 0x01;
    let tampered = parse_and_authenticate_frame(&mut ctx, key);
    assert_eq!(tampered, Err(AEGIS_DTC_AUTH_FAILURE));
    assert_eq!(ctx.dtc_code, AEGIS_DTC_AUTH_FAILURE);
}

#[test]
fn parser_rejects_invalid_payload_length() {
    let key = b"AEGIS_KEY";
    let mut ctx = make_ctx();
    ctx.raw_frame.len = 65;

    let res = parse_and_authenticate_frame(&mut ctx, key);
    assert_eq!(res, Err(AEGIS_DTC_PAYLOAD_BOUNDS));
    assert_eq!(ctx.dtc_code, AEGIS_DTC_PAYLOAD_BOUNDS);
}
