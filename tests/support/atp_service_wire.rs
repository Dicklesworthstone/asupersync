//! The session protocol of the ATP services, written a second time from its description, so that
//! tests can say what the shipped programs never say and can stand between a caller and a service.
//!
//! ```text
//! service  "ATPSVC/1", version (4 bytes), length of the name (1), name, nonce (32)
//! caller   length of the label (1), label, nonce (32), proof (32)
//! service  1 = admitted, 2 = refused, 3 = busy
//! both     frames: length of the body (4), kind (1), code (32), body
//! ```
//!
//! The first frame of the service is an empty message. Numbers are big-endian, every code is an
//! HMAC-SHA256.

#![allow(dead_code)] // no suite needs all of it

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::io::{self, Read, Write};
use std::net::TcpStream;

pub const MESSAGE: u8 = 1;
pub const DATA: u8 = 2;
pub const STILL_AT_IT: u8 = 3;

pub const ADMITTED: u8 = 1;
pub const REFUSED: u8 = 2;
pub const BUSY: u8 = 3;

type Code = [u8; 32];

fn hmac(key: &[u8], parts: &[&[u8]]) -> Code {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    for part in parts {
        hmac.update(part);
    }
    hmac.finalize().into_bytes().into()
}

fn length(bytes: &[u8]) -> [u8; 8] {
    u64::try_from(bytes.len()).unwrap().to_be_bytes()
}

/// What both sides said before the first frame.
#[derive(Debug, Clone, Default)]
pub struct Opening {
    /// Everything that the service said, down to its nonce.
    pub greeting: Vec<u8>,
    pub caller: String,
    pub nonce: Code,
}

impl Opening {
    /// The name of the service, from its greeting.
    pub fn service(&self) -> &str {
        std::str::from_utf8(&self.greeting[13..self.greeting.len() - 32]).unwrap()
    }

    fn secret(&self, token: &str) -> Code {
        let parts = [
            b"asupersync/atp-service-session".as_slice(),
            &self.greeting,
            self.caller.as_bytes(),
            &self.nonce,
        ];
        let [a, b, c, d] = parts.map(length);
        hmac(
            token.as_bytes(),
            &[&a, parts[0], &b, parts[1], &c, parts[2], &d, parts[3]],
        )
    }

    pub fn proof(&self, token: &str) -> Code {
        hmac(&self.secret(token), &[b"the caller has the token"])
    }

    pub fn to_service(&self, token: &str) -> Direction {
        Direction::new(&self.secret(token), b"caller to service")
    }

    pub fn to_caller(&self, token: &str) -> Direction {
        Direction::new(&self.secret(token), b"service to caller")
    }

    /// What the caller answers to the greeting.
    pub fn hello(&self, token: &str) -> Vec<u8> {
        let mut hello = vec![u8::try_from(self.caller.len()).unwrap()];
        hello.extend(self.caller.as_bytes());
        hello.extend(self.nonce);
        hello.extend(self.proof(token));
        hello
    }
}

/// The key of one direction and the number of its next frame.
#[derive(Debug, Clone)]
pub struct Direction {
    key: Code,
    pub next: u64,
}

impl Direction {
    fn new(secret: &Code, purpose: &[u8]) -> Self {
        let key = hmac(secret, &[purpose]);
        Self { key, next: 0 }
    }

    /// The next frame.
    pub fn seal(&mut self, kind: u8, body: impl Into<Vec<u8>>) -> Frame {
        let body = body.into();
        let number = self.next.to_be_bytes();
        self.next += 1;
        let code = hmac(&self.key, &[&number, &[kind], &length(&body), &body]);
        Frame { kind, code, body }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub code: Code,
    pub body: Vec<u8>,
}

impl Frame {
    pub fn read(stream: &mut impl Read) -> io::Result<Self> {
        let mut head = [0; 5];
        stream.read_exact(&mut head)?;
        let [a, b, c, d, kind] = head;
        let mut code = [0; 32];
        stream.read_exact(&mut code)?;
        let length = u32::from_be_bytes([a, b, c, d]);
        let mut body = vec![0; usize::try_from(length).unwrap()];
        stream.read_exact(&mut body)?;
        Ok(Self { kind, code, body })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let length = u32::try_from(self.body.len()).unwrap();
        let mut bytes = length.to_be_bytes().to_vec();
        bytes.push(self.kind);
        bytes.extend(self.code);
        bytes.extend(&self.body);
        bytes
    }

    pub fn write(&self, stream: &mut impl Write) -> io::Result<()> {
        stream.write_all(&self.bytes())
    }
}

pub fn read_greeting(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut greeting = vec![0; 13];
    stream.read_exact(&mut greeting)?;
    if !greeting.starts_with(b"ATPSVC/1") {
        return Err(io::Error::other("this is no greeting"));
    }
    let mut rest = vec![0; usize::from(greeting[12]) + 32];
    stream.read_exact(&mut rest)?;
    greeting.extend(rest);
    Ok(greeting)
}

/// A caller of whatever service answers.
#[derive(Debug)]
pub struct Caller {
    pub stream: TcpStream,
    pub opening: Opening,
    pub to_service: Direction,
    pub to_caller: Direction,
}

impl Caller {
    /// The error of a caller who is turned away is `PermissionDenied`.
    pub fn open(mut stream: TcpStream, caller: &str, token: &str) -> io::Result<Self> {
        let mut opening = Opening {
            greeting: read_greeting(&mut stream)?,
            caller: caller.to_owned(),
            nonce: [0; 32],
        };
        getrandom::fill(&mut opening.nonce).unwrap();
        stream.write_all(&opening.hello(token))?;
        let mut verdict = [0];
        stream.read_exact(&mut verdict)?;
        if verdict != [ADMITTED] {
            let refused = format!("the service answered {verdict:?}");
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, refused));
        }
        let mut session = Self {
            stream,
            to_service: opening.to_service(token),
            to_caller: opening.to_caller(token),
            opening,
        };
        let first = session.receive()?;
        assert_eq!((first.kind, first.body), (MESSAGE, Vec::new()));
        Ok(session)
    }

    pub fn send(&mut self, kind: u8, body: impl Into<Vec<u8>>) -> io::Result<()> {
        self.to_service.seal(kind, body).write(&mut self.stream)
    }

    /// The next frame that says something. It has to be what the service sealed.
    pub fn receive(&mut self) -> io::Result<Frame> {
        loop {
            let frame = Frame::read(&mut self.stream)?;
            let sealed = self.to_caller.seal(frame.kind, frame.body.clone());
            assert_eq!(frame, sealed, "a frame with a wrong code");
            if frame.kind != STILL_AT_IT {
                return Ok(frame);
            }
        }
    }
}

/// One session between a caller and a service, as whoever stands between them sees it. Everything
/// can be read; to alter it takes the token.
#[derive(Debug)]
pub struct Passage {
    pub caller: TcpStream,
    pub service: TcpStream,
    pub opening: Opening,
    /// What the caller answered to the greeting, as it was on the wire.
    pub hello: Vec<u8>,
    /// Frames of the service so far.
    answers: u64,
}

impl Passage {
    /// Passes the beginning on. `None` if the service turned the caller away.
    pub fn open(mut caller: TcpStream, mut service: TcpStream) -> io::Result<Option<Self>> {
        let greeting = read_greeting(&mut service)?;
        caller.write_all(&greeting)?;
        let mut length = [0];
        caller.read_exact(&mut length)?;
        let mut label = vec![0; usize::from(length[0])];
        caller.read_exact(&mut label)?;
        let mut nonce_and_proof = [0; 64];
        caller.read_exact(&mut nonce_and_proof)?;
        let hello = [&length, &label[..], &nonce_and_proof].concat();
        service.write_all(&hello)?;
        let mut verdict = [0];
        service.read_exact(&mut verdict)?;
        caller.write_all(&verdict)?;
        if verdict != [ADMITTED] {
            return Ok(None);
        }
        let mut passage = Self {
            caller,
            service,
            opening: Opening {
                greeting,
                caller: String::from_utf8(label).unwrap(),
                nonce: nonce_and_proof[..32].try_into().unwrap(),
            },
            hello,
            answers: 0,
        };
        let first = passage.answer()?;
        first.write(&mut passage.caller)?;
        Ok(Some(passage))
    }

    /// The next frame of the caller. It goes no further by itself.
    pub fn request(&mut self) -> io::Result<Frame> {
        Frame::read(&mut self.caller)
    }

    /// The next frame of the service that says something. It goes no further by itself; that the
    /// service is still at it does.
    pub fn answer(&mut self) -> io::Result<Frame> {
        loop {
            let frame = Frame::read(&mut self.service)?;
            self.answers += 1;
            if frame.kind != STILL_AT_IT {
                return Ok(frame);
            }
            frame.write(&mut self.caller)?;
        }
    }

    /// Another body in the place of the last answer, from somebody who has the token.
    pub fn instead(&self, token: &str, body: impl Into<Vec<u8>>) -> Frame {
        let mut to_caller = self.opening.to_caller(token);
        to_caller.next = self.answers - 1;
        to_caller.seal(MESSAGE, body)
    }
}
