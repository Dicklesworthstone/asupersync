//! Reproducible FrankenOS UCR-19 downstream consumer example.
//!
//! Uses only `asupersync`'s public runtime and built-in RFC 6330 RaptorQ
//! interfaces—with zero external `raptorq` crate dependency—to prove:
//! 1. Single-runtime task execution via `RuntimeBuilder::current_thread()`.
//! 2. Deterministic RFC 6330 encode -> partial source loss -> repair recovery
//!    -> verifiable `DecodeProof` replay via `asupersync::raptorq`.
//! 3. Independent failing negative control: tampering with a repair symbol
//!    causes bit-exact recovery verification to detect divergence.

use asupersync::raptorq::decoder::{InactivationDecoder, ReceivedSymbol};
use asupersync::raptorq::proof::ProofOutcome;
use asupersync::raptorq::systematic::SystematicEncoder;
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::types::ObjectId;

fn make_source_block(k: usize, symbol_size: usize) -> Vec<Vec<u8>> {
    (0..k)
        .map(|row| {
            (0..symbol_size)
                .map(|col| ((row * 37 + col * 13 + 7) & 0xFF) as u8)
                .collect()
        })
        .collect()
}

fn build_partial_loss_symbols(
    encoder: &SystematicEncoder,
    decoder: &InactivationDecoder,
    source: &[Vec<u8>],
    dropped: &[usize],
    extra_repairs: usize,
) -> Vec<ReceivedSymbol> {
    let k = source.len();
    let l = decoder.params().l;
    let mut received = decoder.constraint_symbols();
    for (esi, data) in source.iter().enumerate() {
        if !dropped.contains(&esi) {
            received.push(ReceivedSymbol::source(esi as u32, data.clone()));
        }
    }
    let repair_upper = (l + extra_repairs) as u32;
    for esi in (k as u32)..repair_upper {
        let (columns, coefficients) = decoder
            .repair_equation(esi)
            .expect("RFC 6330 repair equation must resolve for valid ESI");
        let repair_data = encoder.repair_symbol(esi);
        received.push(ReceivedSymbol::repair(
            esi,
            columns,
            coefficients,
            repair_data,
        ));
    }
    received
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k = 12_usize;
    let symbol_size = 48_usize;
    let seed = 0x1357_2468_9ABC_DEF0_u64;
    let dropped = [1_usize, 4, 8, 10];
    let extra_repairs = 6_usize;
    let object_id = ObjectId::new(0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210);
    let sbn = 17_u8;

    let runtime = RuntimeBuilder::current_thread().build()?;
    let (recovered_ok, proof_verified, negative_control_detected) = runtime.block_on(async move {
        let handle = Runtime::current_handle().expect("block_on installs a runtime handle");
        handle
            .spawn(async move {
                let source = make_source_block(k, symbol_size);
                let encoder = SystematicEncoder::new(&source, symbol_size, seed)
                    .expect("SystematicEncoder builds for valid RFC 6330 parameters");
                let decoder = InactivationDecoder::new(k, symbol_size, seed);
                let received = build_partial_loss_symbols(
                    &encoder,
                    &decoder,
                    &source,
                    &dropped,
                    extra_repairs,
                );

                // Happy path: recover all K source symbols despite 4 dropped source symbols.
                let success = decoder
                    .decode_with_proof(&received, object_id, sbn)
                    .expect("RaptorQ partial-loss recovery must succeed");
                let recovered_ok = success.result.source == source;
                let proof_verified = matches!(success.proof.outcome, ProofOutcome::Success { .. })
                    && success.proof.replay_and_verify(&received).is_ok();

                // Negative control: corrupt the first repair symbol (ESI == K) and verify divergence is caught.
                let mut tampered = received;
                let first_repair = tampered
                    .iter_mut()
                    .find(|sym| !sym.is_source && sym.esi == k as u32)
                    .expect("repair symbol at ESI == K must exist");
                first_repair.data[0] ^= 0xFF;
                let negative_control_detected = match decoder.decode(&tampered) {
                    Ok(decoded) => decoded.source != source,
                    Err(_) => true,
                };

                (recovered_ok, proof_verified, negative_control_detected)
            })
            .await
    });

    assert!(recovered_ok, "expected bit-exact RaptorQ recovery");
    assert!(proof_verified, "expected verified DecodeProof replay");
    assert!(
        negative_control_detected,
        "negative control must detect corrupted repair symbol"
    );

    println!(
        "{{\"contract\":\"UCR-19\",\"runtime_package\":\"asupersync\",\"raptorq_codec\":\"asupersync::raptorq\",\"k\":{k},\"symbol_size\":{symbol_size},\"dropped_source_symbols\":{},\"recovered_exact\":{recovered_ok},\"proof_verified\":{proof_verified},\"negative_control_detected\":{negative_control_detected}}}",
        dropped.len()
    );
    Ok(())
}
