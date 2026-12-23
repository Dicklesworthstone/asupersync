//! Darwin receive-side interface and destination evidence for a bound socket.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;

// Darwin netinet/in.h declares both IP_PKTINFO and IP_RECVPKTINFO as 26.
const IPV4_PACKET_INFO: libc::c_int = 26;
const CONTROL_BYTES: usize = 64;

// Darwin aligns each cmsghdr and its data to four bytes.
#[repr(align(4))]
struct Control([u8; CONTROL_BYTES]);

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReceiveInterface {
    destination: IpAddr,
    interface: NonZeroU32,
}

impl ReceiveInterface {
    #[allow(unsafe_code)]
    pub(crate) fn install(socket: &UdpSocket, interface: NonZeroU32) -> io::Result<Self> {
        let destination = socket.local_addr()?.ip();
        if destination.is_unspecified()
            || destination.is_multicast()
            || matches!(destination, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(destination, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP receive interface requires a concrete unicast listener address",
            ));
        }
        let (level, option) = match destination {
            IpAddr::V4(_) => (libc::IPPROTO_IP, IPV4_PACKET_INFO),
            IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO),
        };
        let enabled: libc::c_int = 1;
        // SAFETY: the borrowed socket stays open and the option reads one
        // initialized C integer during the call. Neither pointer is retained.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw const enabled).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            destination,
            interface,
        })
    }

    /// Consume one datagram. A discarded packet is distinct from an empty queue.
    #[allow(unsafe_code)]
    pub(crate) fn receive(
        self,
        socket: &UdpSocket,
        bytes: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        let mut control = Control([0; CONTROL_BYTES]);
        let mut data = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        // SAFETY: try_init supplies zeroed sockaddr_storage and its writable
        // capacity. recvmsg receives only initialized descriptors of live
        // writable buffers, borrows the open socket and retains no pointers.
        // The reported lengths are checked before use.
        let ((count, matched), source) = unsafe {
            socket2::SockAddr::try_init(|address, address_len| {
                let mut message = libc::msghdr {
                    msg_name: address.cast(),
                    msg_namelen: *address_len,
                    msg_iov: &raw mut data,
                    msg_iovlen: 1,
                    msg_control: control.0.as_mut_ptr().cast(),
                    msg_controllen: CONTROL_BYTES as libc::socklen_t,
                    msg_flags: 0,
                };
                let count = libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0);
                let count = usize::try_from(count).map_err(|_| io::Error::last_os_error())?;
                let expected_source_len = match self.destination {
                    IpAddr::V4(_) => size_of::<libc::sockaddr_in>(),
                    IpAddr::V6(_) => size_of::<libc::sockaddr_in6>(),
                };
                let source_len = message.msg_namelen as usize;
                if source_len > *address_len as usize {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "UDP receive returned an oversized source address",
                    ));
                }
                *address_len = message.msg_namelen;
                let matched = count <= bytes.len()
                    && source_len == expected_source_len
                    && message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0
                    && control
                        .0
                        .get(..message.msg_controllen as usize)
                        .and_then(packet_info)
                        == Some((self.interface, self.destination));
                Ok((count, matched))
            })
        }?;
        Ok(if matched {
            source
                .as_socket()
                .filter(|source| source.is_ipv4() == self.destination.is_ipv4())
                .map(|source| (count, source))
        } else {
            None
        })
    }
}

// The two Darwin packet-info layouts contain only four-byte-aligned fields.
// Accept exactly one record. A missing, duplicate, truncated, or unrelated
// record supplies no proof and never reaches the caller's packet parser.
fn packet_info(control: &[u8]) -> Option<(NonZeroU32, IpAddr)> {
    let (length, rest) = control.split_first_chunk::<4>()?;
    let (level, rest) = rest.split_first_chunk::<4>()?;
    let (kind, data) = rest.split_first_chunk::<4>()?;
    if u32::from_ne_bytes(*length) as usize != control.len() {
        return None;
    }
    match (
        libc::c_int::from_ne_bytes(*level),
        libc::c_int::from_ne_bytes(*kind),
    ) {
        (libc::IPPROTO_IP, IPV4_PACKET_INFO) => {
            let ([interface, _, destination], []) = data.as_chunks::<4>() else {
                return None;
            };
            let interface = NonZeroU32::new(u32::from_ne_bytes(*interface))?;
            Some((interface, IpAddr::from(*destination)))
        }
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
            let (destination, interface) = data.split_first_chunk::<16>()?;
            let interface = NonZeroU32::new(u32::from_ne_bytes(interface.try_into().ok()?))?;
            Some((interface, IpAddr::from(*destination)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::Cx;
    use crate::net::quic_native::{QuicUdpEndpoint, QuicUdpEndpointConfig};
    use crate::runtime::RuntimeBuilder;
    use std::task::{Context, Poll, Waker};

    #[allow(unsafe_code)]
    fn loopback_index() -> NonZeroU32 {
        // SAFETY: the immutable C string lives throughout this non-retaining lookup.
        let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
        NonZeroU32::new(index).expect("Darwin loopback")
    }

    #[test]
    fn darwin_guard_filters_every_datagram_and_counts_discarded_work() {
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        runtime.block_on(runtime.handle().spawn(async {
            let owner = Cx::current().expect("native I/O context");
            let index = loopback_index();
            let wrong_index = if index.get() == 1 {
                NonZeroU32::new(2).unwrap()
            } else {
                NonZeroU32::MIN
            };
            let config = QuicUdpEndpointConfig {
                max_packet_size: 64,
                max_batch_size: 3,
                ..QuicUdpEndpointConfig::default()
            };
            // `Context` is not `Send`, so none may live across an await.
            let poll = |endpoint: &mut QuicUdpEndpoint| {
                endpoint.poll_receive_batch(&owner, &Context::from_waker(Waker::noop()), 3)
            };
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let address = address.parse().unwrap();
                let peer = UdpSocket::bind(address).unwrap();
                let mut endpoint = QuicUdpEndpoint::bind_on_receive_interface(
                    &owner,
                    address,
                    index,
                    config.clone(),
                )
                .await
                .unwrap();
                for payload in [&[0; 65][..], b"first", &[0; 65], b"second"] {
                    peer.send_to(payload, endpoint.local_addr()).unwrap();
                }
                let Poll::Ready(Ok(first)) = poll(&mut endpoint) else {
                    panic!("queued loopback datagrams must make progress");
                };
                assert_eq!(first.len(), 1);
                assert_eq!(first[0].data, b"first");
                assert_eq!(first[0].src_addr, peer.local_addr().unwrap());
                let Poll::Ready(Ok(second)) = poll(&mut endpoint) else {
                    panic!("discarded datagrams still count toward the first batch");
                };
                assert_eq!(second.len(), 1);
                assert_eq!(second[0].data, b"second");

                let mut wrong = QuicUdpEndpoint::bind_on_receive_interface(
                    &owner,
                    address,
                    wrong_index,
                    config.clone(),
                )
                .await
                .unwrap();
                for payload in [b"one", b"two"] {
                    peer.send_to(payload, wrong.local_addr()).unwrap();
                }
                assert!(poll(&mut wrong).is_pending());
                assert!(poll(&mut wrong).is_pending());
                assert_eq!(
                    wrong
                        .metrics()
                        .packets_received
                        .load(crate::sync::atomic::Ordering::Relaxed),
                    0,
                );
            }
        }));
    }

    #[test]
    fn darwin_guard_refuses_missing_ambiguous_and_unqualified_packet_info() {
        let mut info = Vec::new();
        info.extend(24_u32.to_ne_bytes());
        info.extend(libc::IPPROTO_IP.to_ne_bytes());
        info.extend(IPV4_PACKET_INFO.to_ne_bytes());
        info.extend(7_u32.to_ne_bytes());
        info.extend([0, 0, 0, 0]);
        info.extend([127, 0, 0, 1]);
        assert_eq!(
            packet_info(&info),
            Some((NonZeroU32::new(7).unwrap(), IpAddr::from([127, 0, 0, 1])))
        );
        assert!(packet_info(&[]).is_none());
        assert!(packet_info(&info[..23]).is_none());
        assert!(packet_info(&[info.as_slice(), info.as_slice()].concat()).is_none());
        info[12..16].fill(0);
        assert!(packet_info(&info).is_none());
    }
}
