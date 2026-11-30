//! Non-consuming reads of retained JetStream messages.
//!
//! Use the stream message-get API rather than creating a consumer or advancing
//! a cursor. The latest concrete-subject revision can be fed directly into
//! conditional publishing.

use super::{ConsumerConfig, JetStreamContext, JsError, push_checkpoint};
use crate::codec::base64::STANDARD;
use crate::cx::Cx;
use crate::messaging::nats::validate_nats_publish_subject;
use std::fmt;

/// A retained message read directly from a JetStream stream.
///
/// Unlike a delivered consumer message, this has no acknowledgment obligation.
/// Reading it does not create a consumer, reserve acknowledgment credit, or
/// change a consumer's cursor.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// Original NATS publication subject.
    pub subject: String,
    /// Stream-wide sequence (also the revision for a subject-scoped CAS).
    pub sequence: u64,
    /// Original binary message body.
    pub payload: Vec<u8>,
    /// Raw NATS header block, if one was stored.
    pub headers: Option<Vec<u8>>,
    /// Server-provided publication timestamp as RFC3339 text.
    ///
    /// Preserved as text rather than rounded to local clock precision.
    pub published_at: String,
}

impl fmt::Debug for StoredMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredMessage")
            .field("subject", &self.subject)
            .field("sequence", &self.sequence)
            .field("payload_len", &self.payload.len())
            .field("headers_len", &self.headers.as_ref().map(Vec::len))
            .field("published_at", &self.published_at)
            .finish()
    }
}

#[derive(Clone, Copy)]
enum Lookup<'a> {
    Sequence(u64),
    LastForSubject(&'a str),
}

impl JetStreamContext {
    /// Read a retained stream message by its nonzero stream sequence.
    ///
    /// Returns None only when JetStream reports that the message is not
    /// retained. A missing stream, permissions failure, timeout, cancellation,
    /// or malformed response remains an error. This uses the normal JetStream
    /// API endpoint and does not require the stream's direct-access option.
    pub async fn get_message(
        &mut self,
        cx: &Cx,
        stream: &str,
        sequence: u64,
    ) -> Result<Option<StoredMessage>, JsError> {
        self.get_stored_message(cx, stream, Lookup::Sequence(sequence))
            .await
    }

    /// Read the latest retained message on one exact publication subject.
    ///
    /// Wildcards are deliberately refused: the returned stream sequence can
    /// be used as the expectation in
    /// [PublishOptions::expected_last_subject_sequence](super::PublishOptions::expected_last_subject_sequence)
    /// for a subsequent conditional publication on that same subject. A
    /// concurrent change is detected by the broker, not a local lock.
    ///
    /// An absent message is not proof that the subject was never published;
    /// retention may have removed its history. No consumer state is changed.
    pub async fn get_last_message(
        &mut self,
        cx: &Cx,
        stream: &str,
        subject: &str,
    ) -> Result<Option<StoredMessage>, JsError> {
        self.get_stored_message(cx, stream, Lookup::LastForSubject(subject))
            .await
    }

    async fn get_stored_message(
        &mut self,
        cx: &Cx,
        stream: &str,
        lookup: Lookup<'_>,
    ) -> Result<Option<StoredMessage>, JsError> {
        push_checkpoint(cx)?;
        ConsumerConfig::validate_stream_name(stream)?;
        let request = match lookup {
            Lookup::Sequence(0) => {
                return Err(JsError::InvalidConfig(
                    "stored message sequence must be nonzero".to_string(),
                ));
            }
            Lookup::Sequence(sequence) => serde_json::json!({ "seq": sequence }),
            Lookup::LastForSubject(subject) => {
                validate_nats_publish_subject(subject, "last_by_subj")
                    .map_err(|err| JsError::InvalidConfig(err.to_string()))?;
                serde_json::json!({ "last_by_subj": subject })
            }
        };
        let subject = format!("{}.STREAM.MSG.GET.{stream}", self.prefix);
        let payload = request.to_string();
        let response = self.client.request(cx, &subject, payload.as_bytes()).await?;
        parse_stored_message(&response.payload, lookup)
    }
}

// Deserialize typed fields rather than recursively searching for key names:
// wrapper metadata cannot supply the revision, duplicate fields are rejected,
// and malformed JSON cannot manufacture a successful read.
#[derive(serde::Deserialize)]
struct ReadResponse {
    message: Option<WireMessage>,
    error: Option<WireError>,
}

#[derive(serde::Deserialize)]
struct WireError {
    code: u32,
    err_code: Option<u32>,
    description: Option<String>,
}

#[derive(serde::Deserialize)]
struct WireMessage {
    subject: String,
    seq: u64,
    time: String,
    // nats-server omits empty byte slices when serializing a stored message.
    data: Option<String>,
    hdrs: Option<String>,
}

fn decode_bytes(encoded: &str, field: &str) -> Result<Vec<u8>, JsError> {
    STANDARD
        .decode(encoded)
        .map_err(|_| JsError::ParseError(format!("invalid stored message {field} base64")))
}

fn parse_stored_message(
    payload: &[u8],
    lookup: Lookup<'_>,
) -> Result<Option<StoredMessage>, JsError> {
    let response: ReadResponse = serde_json::from_slice(payload)
        .map_err(|_| JsError::ParseError("invalid stored message response JSON".to_string()))?;
    let message = match (response.message, response.error) {
        (Some(message), None) => message,
        (None, Some(error)) => {
            let description = error
                .description
                .unwrap_or_else(|| "unknown error".to_string());
            return match (error.code, error.err_code) {
                // JSNoMessageFoundErr. Other 404s (including authorization
                // or an unknown endpoint) must not become an absent revision.
                (404, Some(10037)) => Ok(None),
                (_, Some(10059)) => Err(JsError::StreamNotFound(description)),
                (code, _) => Err(JsError::Api { code, description }),
            };
        }
        _ => {
            return Err(JsError::ParseError(
                "stored message response must contain either message or error".to_string(),
            ));
        }
    };
    validate_nats_publish_subject(&message.subject, "stored message subject")
        .map_err(|_| JsError::ParseError("invalid stored message subject".to_string()))?;
    if message.seq == 0 || message.time.is_empty() {
        return Err(JsError::ParseError(
            "stored message is missing a nonzero sequence or timestamp".to_string(),
        ));
    }
    let matches_lookup = match lookup {
        Lookup::Sequence(sequence) => sequence == message.seq,
        Lookup::LastForSubject(subject) => subject == message.subject,
    };
    if !matches_lookup {
        return Err(JsError::ParseError(
            "stored message does not match the requested revision or subject".to_string(),
        ));
    }

    Ok(Some(StoredMessage {
        subject: message.subject,
        sequence: message.seq,
        payload: decode_bytes(message.data.as_deref().unwrap_or(""), "data")?,
        headers: message
            .hdrs
            .as_deref()
            .map(|headers| decode_bytes(headers, "headers"))
            .transpose()?,
        published_at: message.time,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messaging::nats::{NatsClient, NatsConfig};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    const BINARY_REPLY: &[u8] = br#"{"type":"io.nats.jetstream.api.v1.stream_msg_get_response","message":{"subject":"orders.one","seq":7,"data":"AP+A","hdrs":"TkFUUy8xLjANCg0K","time":"2026-11-30T21:00:00.123456789Z"}}"#;
    const EMPTY_REPLY: &[u8] = br#"{"message":{"subject":"orders.one","seq":8,"time":"2026-11-30T21:00:01Z"}}"#;
    const ABSENT_REPLY: &[u8] =
        br#"{"error":{"code":404,"err_code":10037,"description":"no message found"}}"#;

    #[test]
    fn stored_message_parses_binary_header_and_empty_payload() {
        let message = parse_stored_message(BINARY_REPLY, Lookup::Sequence(7))
            .expect("read response")
            .expect("retained message");
        assert_eq!(message.subject, "orders.one");
        assert_eq!(message.sequence, 7);
        assert_eq!(message.payload, [0, 255, 128]);
        assert_eq!(
            message.headers.as_deref(),
            Some(b"NATS/1.0\r\n\r\n".as_slice())
        );
        assert_eq!(message.published_at, "2026-11-30T21:00:00.123456789Z");
        let empty = parse_stored_message(EMPTY_REPLY, Lookup::LastForSubject("orders.one"))
            .expect("empty body response")
            .expect("retained empty message");
        assert_eq!(empty.sequence, 8);
        assert!(empty.payload.is_empty());
        assert!(empty.headers.is_none());
    }

    #[test]
    fn stored_message_only_known_absence_becomes_none() {
        assert!(
            parse_stored_message(ABSENT_REPLY, Lookup::Sequence(7))
                .unwrap()
                .is_none()
        );
        for reply in [
            br#"{"error":{"code":404,"description":"unknown endpoint"}}"#.as_slice(),
            br#"{"error":{"code":403,"err_code":10037,"description":"permission denied"}}"#,
            br#"{"error":{"code":503,"description":"unavailable"}}"#,
        ] {
            assert!(matches!(
                parse_stored_message(reply, Lookup::Sequence(7)),
                Err(JsError::Api { .. })
            ));
        }
        assert!(matches!(
            parse_stored_message(
                br#"{"error":{"code":404,"err_code":10059,"description":"stream not found"}}"#,
                Lookup::Sequence(7)
            ),
            Err(JsError::StreamNotFound(_))
        ));
    }

    #[test]
    fn stored_message_rejects_invalid_or_misbound_response() {
        for reply in [
            br#"{}"#.as_slice(),
            br#"{"subject":"orders.one","seq":7,"time":"2026-11-30T21:00:00Z","message":{}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"seq":8,"time":"t"}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"time":"t","data":"AA=A"}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"time":"t","hdrs":"??=="}}"#,
            br#"{"message":{"subject":"orders.*","seq":7,"time":"t"}}"#,
            br#"{"message":{"subject":"orders.one","seq":0,"time":"t"}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"time":""}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"time":"t"},"error":{"code":404,"err_code":10037}}"#,
            br#"{"message":{"subject":"orders.one","seq":7,"time":"t"}} trailing"#,
        ] {
            assert!(matches!(
                parse_stored_message(reply, Lookup::Sequence(7)),
                Err(JsError::ParseError(_))
            ));
        }
        assert!(matches!(
            parse_stored_message(BINARY_REPLY, Lookup::Sequence(8)),
            Err(JsError::ParseError(_))
        ));
        assert!(matches!(
            parse_stored_message(BINARY_REPLY, Lookup::LastForSubject("orders.two")),
            Err(JsError::ParseError(_))
        ));
    }

    fn read_line(stream: &mut TcpStream) -> String {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).expect("read NATS line");
            line.push(byte[0]);
            assert!(line.len() <= 8192, "NATS line too long");
        }
        String::from_utf8(line).expect("NATS protocol UTF-8")
    }

    fn answer_read(stream: &mut TcpStream, expected: &serde_json::Value, response: &[u8]) {
        let sub = read_line(stream);
        let sub: Vec<_> = sub.split_whitespace().collect();
        assert_eq!(sub.len(), 3);
        assert_eq!(sub[0], "SUB");
        let inbox = sub[1];
        let sid = sub[2];
        let publish = read_line(stream);
        let publish: Vec<_> = publish.split_whitespace().collect();
        assert_eq!(publish.len(), 4);
        assert_eq!(publish[..3], ["PUB", "$JS.DOMAIN.API.STREAM.MSG.GET.ORDERS", inbox]);
        let size: usize = publish[3].parse().expect("request body size");
        assert!(size < 4096);
        let mut bytes = vec![0; size + 2];
        stream.read_exact(&mut bytes).expect("request body");
        assert_eq!(&bytes[size..], b"\r\n");
        assert_eq!(
            &serde_json::from_slice::<serde_json::Value>(&bytes[..size]).unwrap(),
            expected
        );
        write!(stream, "MSG {inbox} {sid} {}\r\n", response.len()).unwrap();
        stream.write_all(response).unwrap();
        stream.write_all(b"\r\n").unwrap();
        assert_eq!(read_line(stream), format!("UNSUB {sid}\r\n"));
    }

    async fn read_journey(cx: Cx, addr: std::net::SocketAddr) {
        let client = NatsClient::connect_with_config(
            &cx,
            NatsConfig {
                host: addr.ip().to_string(),
                port: addr.port(),
                request_timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .await
        .expect("connect stored message peer");
        let mut js = JetStreamContext::with_prefix(client, "$JS.DOMAIN.API");

        // No invalid request should create an inbox or send a PUB.
        for (stream, sequence) in [("ORDERS", 0), ("BAD.*", 1)] {
            assert!(matches!(
                js.get_message(&cx, stream, sequence).await,
                Err(JsError::InvalidConfig(_))
            ));
        }
        for subject in ["", "orders.*", "orders.>", "orders..one", "orders.\r\none"] {
            assert!(matches!(
                js.get_last_message(&cx, "ORDERS", subject).await,
                Err(JsError::InvalidConfig(_))
            ));
        }

        let message = js.get_message(&cx, "ORDERS", 7).await.unwrap().unwrap();
        assert_eq!(message.payload, [0, 255, 128]);
        assert_eq!(message.sequence, 7);
        assert!(
            js.get_message(&cx, "ORDERS", 99)
                .await
                .unwrap()
                .is_none()
        );
        let latest = js
            .get_last_message(&cx, "ORDERS", "orders.one")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.sequence, 8);
        assert!(latest.payload.is_empty());
        assert!(matches!(
            js.get_last_message(&cx, "ORDERS", "orders.two").await,
            Err(JsError::ParseError(_))
        ));
        js.client().close(&cx).await.expect("close client");
    }

    #[test]
    fn stored_message_read_uses_real_request_transport_and_retires_inboxes() {
        for supervised in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind read peer");
            let addr = listener.local_addr().unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept read client");
                stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
                stream.write_all(
                    b"INFO {\"server_id\":\"stored-peer\",\"version\":\"2.11.0\",\"proto\":1,\"max_payload\":1048576,\"headers\":true}\r\n",
                ).unwrap();
                assert!(read_line(&mut stream).starts_with("CONNECT "));
                answer_read(&mut stream, &serde_json::json!({"seq":7}), BINARY_REPLY);
                answer_read(&mut stream, &serde_json::json!({"seq":99}), ABSENT_REPLY);
                answer_read(&mut stream, &serde_json::json!({"last_by_subj":"orders.one"}), EMPTY_REPLY);
                answer_read(&mut stream, &serde_json::json!({"last_by_subj":"orders.two"}), EMPTY_REPLY);
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).expect("read client closed"), 0);
            });
            let runtime = crate::runtime::RuntimeBuilder::new()
                .worker_threads(1)
                .build()
                .expect("build read runtime");
            if supervised {
                runtime.block_on(runtime.handle().spawn(async move {
                    read_journey(Cx::current().expect("task context"), addr).await;
                }));
            } else {
                runtime.block_on(read_journey(Cx::for_testing(), addr));
            }
            peer.join().expect("read peer joined");
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }
}
