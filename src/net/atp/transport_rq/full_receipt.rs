//! Completion checks for full-object RQ sends, including bonded donors.
//!
//! Delta no-op and changed-chunk proofs have separate session binding and
//! transfer accounting. They must continue through their own validators.

use super::{Frame, FrameType, ReceiveReceipt, RqError, bounded_refusal_reason, parse_json};

/// Require the receiver's success claim to agree with the sender's transfer.
///
/// The expected file count is the number of logical files, after expanding
/// packed entries and coalescing fragments. Accepted-symbol and repair-round
/// counters are deliberately not compared: bonded receipts aggregate donors,
/// and redundant or dropped symbols need not match a donor's send counters.
pub(super) fn validate_full_receipt(
    receipt: &ReceiveReceipt,
    expected_bytes: u64,
    expected_files: u32,
) -> Result<(), RqError> {
    if !receipt.committed {
        return Err(RqError::Integrity(
            receipt
                .reason
                .clone()
                .unwrap_or_else(|| "receiver did not commit".to_string()),
        ));
    }
    if !receipt.sha_ok || !receipt.merkle_ok || receipt.reason.is_some() {
        return Err(RqError::Integrity(
            "committed RQ proof contains a failed integrity check or a failure reason".to_string(),
        ));
    }
    if receipt.bytes_received != expected_bytes || receipt.files != expected_files {
        return Err(RqError::Integrity(
            "committed RQ proof totals disagree with the full-object transfer".to_string(),
        ));
    }
    Ok(())
}

/// The error of a sender whose receiver ended the transfer with `frame`, a
/// receipt without a commit. The proofs of a signed delta session have another
/// form and are not judged here.
pub(super) fn refusal(frame: &Frame) -> Option<RqError> {
    if frame.frame_type() != FrameType::Proof {
        return None;
    }
    let receipt: ReceiveReceipt = parse_json(frame).ok()?;
    if receipt.committed {
        return None;
    }
    let reason = receipt
        .reason
        .unwrap_or_else(|| "receiver did not commit".to_string());
    Some(RqError::Integrity(bounded_refusal_reason(reason)))
}

#[cfg(test)]
mod tests {
    use super::super::json_frame;
    use super::*;

    #[test]
    fn only_a_receipt_without_a_commit_is_a_refusal() {
        let mut answer = receipt(0, 0);
        let committed = json_frame(FrameType::Proof, &answer).expect("frame");
        assert!(refusal(&committed).is_none());

        answer.committed = false;
        answer.reason = Some("é".repeat(400));
        let other = json_frame(FrameType::ObjectRequest, &answer).expect("frame");
        assert!(refusal(&other).is_none());
        let refused = json_frame(FrameType::Proof, &answer).expect("frame");
        assert!(matches!(
            refusal(&refused),
            Some(RqError::Integrity(reason)) if reason == "é".repeat(256)
        ));

        answer.reason = None;
        let silent = json_frame(FrameType::Proof, &answer).expect("frame");
        assert!(matches!(
            refusal(&silent),
            Some(RqError::Integrity(reason)) if reason == "receiver did not commit"
        ));
        let signed = json_frame(FrameType::Proof, &serde_json::json!({ "receipt": answer }));
        assert!(refusal(&signed.expect("frame")).is_none());
    }

    fn receipt(bytes: u64, files: u32) -> ReceiveReceipt {
        ReceiveReceipt {
            committed: true,
            bytes_received: bytes,
            files,
            sha_ok: true,
            merkle_ok: true,
            symbols_accepted: 17,
            feedback_rounds: 2,
            reason: None,
            committed_paths: Vec::new(),
        }
    }

    #[test]
    fn full_receipt_accepts_exact_totals_including_empty_and_maximum() {
        for (bytes, files) in [(0, 0), (0, 1), (8192, 3), (u64::MAX, u32::MAX)] {
            validate_full_receipt(&receipt(bytes, files), bytes, files)
                .expect("matching verified receipt");
        }
    }

    #[test]
    fn full_receipt_refusal_preserves_the_receiver_reason() {
        let mut refused = receipt(0, 0);
        refused.committed = false;
        refused.reason = Some("staging disk is full".to_string());
        assert!(matches!(
            validate_full_receipt(&refused, 8192, 3),
            Err(RqError::Integrity(reason)) if reason == "staging disk is full"
        ));
        refused.reason = None;
        assert!(matches!(
            validate_full_receipt(&refused, 8192, 3),
            Err(RqError::Integrity(reason)) if reason == "receiver did not commit"
        ));
    }

    #[test]
    fn full_receipt_rejects_contradictory_success_and_wrong_totals() {
        for case in 0..7 {
            let mut invalid = receipt(8192, 3);
            match case {
                0 => invalid.sha_ok = false,
                1 => invalid.merkle_ok = false,
                2 => invalid.reason = Some(String::new()),
                3 => invalid.bytes_received -= 1,
                4 => invalid.bytes_received += 1,
                5 => invalid.files -= 1,
                6 => invalid.files += 1,
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    validate_full_receipt(&invalid, 8192, 3),
                    Err(RqError::Integrity(_))
                ),
                "invalid committed receipt case {case} must fail closed"
            );
        }
    }

    #[test]
    fn full_receipt_counts_logical_files_and_allows_aggregate_donor_counters() {
        // Two packed wire objects may contain three logical files. A bonded
        // receiver may also accept symbols from donors other than this one.
        let mut aggregate = receipt(8192, 3);
        aggregate.symbols_accepted = u64::MAX;
        aggregate.feedback_rounds = u32::MAX;
        aggregate.committed_paths = vec!["receiver-local-path".to_string()];
        validate_full_receipt(&aggregate, 8192, 3).expect("logical totals agree");
        assert!(matches!(
            validate_full_receipt(&aggregate, 8192, 2),
            Err(RqError::Integrity(_))
        ));
    }
}
