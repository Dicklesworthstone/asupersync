//! Standalone public-interface consumer for FrankenOS UCR-34 (joint ATP TCP
//! control + UDP data authenticated encryption).

use std::process::ExitCode;

use asupersync::net::atp::crypto::{
    ATP_JOINT_CRYPTO_VERSION_V1, JointTransportSession, ProtectedDualTransportReceiver,
    ProtectedPayloadKind, ProtectedTransferManifest, SessionRole, SessionRootKey, TransportChannel,
    TransportCipherSuite, TransportCryptoError, TransportProtectionPolicy, encode_symbol_chunk,
};
use sha2::{Digest, Sha256};

fn main() -> ExitCode {
    let failing_control = std::env::args().any(|arg| arg == "--failing-control");
    let policy = TransportProtectionPolicy {
        required_suite: TransportCipherSuite::ChaCha20Poly1305,
        max_records_per_epoch: 2,
        ..TransportProtectionPolicy::default()
    };

    // Unprotected downgrade must always fail closed.
    let key_a = match SessionRootKey::new([0x3Au8; 32]) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("UCR34_FAIL key_init={e}");
            return ExitCode::FAILURE;
        }
    };
    if !matches!(
        JointTransportSession::establish(
            SessionRole::Initiator,
            [0x10u8; 16],
            "consumer-downgrade",
            ATP_JOINT_CRYPTO_VERSION_V1,
            None,
            policy.clone(),
            &key_a,
        ),
        Err(TransportCryptoError::UnprotectedDowngradeDenied(_))
    ) {
        eprintln!("UCR34_FAIL downgrade_not_denied");
        return ExitCode::FAILURE;
    }

    let mut sender = match JointTransportSession::establish(
        SessionRole::Initiator,
        [0x10u8; 16],
        "consumer-transfer",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy.clone(),
        &key_a,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("UCR34_FAIL sender={e}");
            return ExitCode::FAILURE;
        }
    };
    let rx_sess = match JointTransportSession::establish(
        SessionRole::Responder,
        [0x10u8; 16],
        "consumer-transfer",
        ATP_JOINT_CRYPTO_VERSION_V1,
        Some(TransportCipherSuite::ChaCha20Poly1305),
        policy,
        &key_a,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("UCR34_FAIL receiver={e}");
            return ExitCode::FAILURE;
        }
    };
    let mut receiver = ProtectedDualTransportReceiver::new(rx_sess);

    let payload: Vec<u8> = (0..512u32)
        .map(|i| (i.wrapping_mul(17) & 0xFF) as u8)
        .collect();
    let digest: [u8; 32] = Sha256::digest(&payload).into();
    let manifest = ProtectedTransferManifest {
        chunk_count: 2,
        total_bytes: payload.len() as u64,
        payload_sha256: digest,
    };

    let manifest_pkt = match sender.seal(
        TransportChannel::TcpControl,
        ProtectedPayloadKind::ControlManifest,
        &manifest.to_bytes(),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("UCR34_FAIL seal_manifest={e}");
            return ExitCode::FAILURE;
        }
    };
    let mut sym0 = match sender.seal(
        TransportChannel::UdpSymbols,
        ProtectedPayloadKind::DataSymbol,
        &encode_symbol_chunk(0, &payload[..256]),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("UCR34_FAIL seal_sym0={e}");
            return ExitCode::FAILURE;
        }
    };
    let sym1 = match sender.seal(
        TransportChannel::UdpSymbols,
        ProtectedPayloadKind::DataSymbol,
        &encode_symbol_chunk(1, &payload[256..]),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("UCR34_FAIL seal_sym1={e}");
            return ExitCode::FAILURE;
        }
    };

    if failing_control {
        // Negative control: flip one bit in UDP symbol ciphertext and prove
        // receiver rejects authentication and publishes ZERO data or receipt.
        sym0.ciphertext[0] ^= 0xFF;
    }

    if let Err(e) = receiver.ingest_control_packet(&manifest_pkt) {
        eprintln!("UCR34_FAIL ingest_manifest={e}");
        return ExitCode::FAILURE;
    }
    // Deliver reordered (sym1 then sym0).
    if let Err(e) = receiver.ingest_symbol_packet(&sym1, true) {
        eprintln!("UCR34_FAIL ingest_sym1={e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = receiver.ingest_symbol_packet(&sym0, true) {
        if failing_control && e == TransportCryptoError::AuthenticationFailed {
            let published_none = receiver.published_payload().is_none();
            let receipt_err = receiver.finalize_and_seal_receipt().is_err();
            println!(
                "UCR34_NEGATIVE_CONTROL_REJECTED_TAMPER published_none={published_none} receipt_err={receipt_err}"
            );
            return ExitCode::FAILURE;
        }
        eprintln!("UCR34_FAIL ingest_sym0={e}");
        return ExitCode::FAILURE;
    }

    let (receipt, receipt_pkt) = match receiver.finalize_and_seal_receipt() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("UCR34_FAIL finalize={e}");
            return ExitCode::FAILURE;
        }
    };
    let verified = sender
        .open(TransportChannel::TcpControl, &receipt_pkt)
        .is_ok();
    sender.shutdown();
    receiver.session_mut().shutdown();

    if !verified || receiver.published_payload() != Some(payload.as_slice()) {
        eprintln!("UCR34_FAIL verify_mismatch");
        return ExitCode::FAILURE;
    }

    println!(
        "UCR34_STANDALONE_CONSUMER_PASS verified_bytes={} verified_chunks={} auth_failures={} replay_rejections={}",
        receipt.verified_bytes,
        receipt.verified_chunks,
        receiver.stats().auth_failures,
        receiver.stats().replay_rejections
    );
    ExitCode::SUCCESS
}
