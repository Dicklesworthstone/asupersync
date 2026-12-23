//! ATP compatibility adapter contract tests.
//!
//! Related bead: asupersync-lgssby.

use asupersync::atp::adapter::webtransport::{
    WebTransportAdapter, WebTransportConfig, WebTransportSession,
};
use asupersync::atp::object::{ContentId, ObjectId};
use asupersync::atp::{AdapterManager, AdapterNegotiation, AdapterSession};
use asupersync::net::atp::h3::{
    AdapterConfig, AtpH3Adapter, AtpH3Error, H3_WEBTRANSPORT_ADAPTER_KIND,
    NATIVE_ATP_FOUNDATION_KIND,
};
use asupersync::types::TraceId;
use futures_lite::future::block_on;

/// v0.7.0 released these structs with public fields only, so code outside this crate may name them
/// all. A new field stops that code from compiling, and this test with it.
#[test]
fn structs_of_v0_7_0_still_have_the_same_fields() {
    let object = ObjectId::content(ContentId::from_bytes(b"v0.7.0"));
    block_on(async {
        let mut manager = AdapterManager::new(asupersync::atp::AdapterConfig::default());
        let AdapterNegotiation {
            selected_adapter,
            feature_parity,
            downgrade_reasons,
            performance_caveats,
            adapter_metadata,
            negotiated_at,
        } = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("negotiation");
        let negotiation = AdapterNegotiation {
            selected_adapter,
            feature_parity,
            downgrade_reasons,
            performance_caveats,
            adapter_metadata,
            negotiated_at,
        };
        let id = manager
            .start_session(negotiation, object.clone())
            .await
            .expect("session");
        let AdapterSession {
            session_id,
            negotiation,
            started_at,
            last_activity,
            stats,
        } = manager.close_session(&id).expect("the session is active");
        let session = AdapterSession {
            session_id,
            negotiation,
            started_at,
            last_activity,
            stats,
        };
        assert_eq!(session.session_id, id);

        let mut adapter = WebTransportAdapter::new(WebTransportConfig::default());
        let id = adapter
            .start_session(object, "https://example.com/atp")
            .await
            .expect("session");
        let WebTransportSession {
            session_id,
            connection_state,
            active_streams,
            outbound_datagrams,
            session_stats,
            created_at,
        } = adapter.session(&id).expect("the session is active").clone();
        let session = WebTransportSession {
            session_id,
            connection_state,
            active_streams,
            outbound_datagrams,
            session_stats,
            created_at,
        };
        assert_eq!(session.session_id, id);
    });
}

#[test]
fn h3_webtransport_negotiation_report_is_stable_and_not_foundational() {
    let adapter = AtpH3Adapter::new(AdapterConfig::default());
    let report = adapter.negotiation_report();

    assert_eq!(report, adapter.negotiation_report());
    assert_eq!(report.adapter_kind, H3_WEBTRANSPORT_ADAPTER_KIND);
    assert_eq!(report.foundation_kind, NATIVE_ATP_FOUNDATION_KIND);
    assert!(report.adapter_after_native);
    assert!(!report.replacement_for_native_quic);
    assert!(
        report
            .supported_features
            .windows(2)
            .all(|pair| pair[0] <= pair[1])
    );
    assert!(report.constraints.windows(2).all(|pair| pair[0] <= pair[1]));
    assert!(
        report
            .downgrades
            .windows(2)
            .all(|pair| pair[0].feature <= pair[1].feature)
    );
    assert!(
        report
            .downgrades
            .iter()
            .any(|downgrade| downgrade.reason_code == "native_quic_migration_unavailable")
    );
}

#[test]
fn h3_webtransport_unsupported_feature_error_reports_downgrade() {
    let adapter = AtpH3Adapter::new(AdapterConfig::default());
    let error = adapter.unsupported_feature_error("Raw UDP socket access");

    let AtpH3Error::UnsupportedFeature(message) = error else {
        panic!("expected unsupported-feature error");
    };

    assert!(message.contains(H3_WEBTRANSPORT_ADAPTER_KIND));
    assert!(message.contains(NATIVE_ATP_FOUNDATION_KIND));
    assert!(message.contains("replacement_for_native_quic=false"));
    assert!(message.contains("downgrade_reason=raw_udp_unavailable"));
    assert!(!message.contains("127.0.0.1"));
    assert!(!message.contains("secret"));
}
