//! US1 acceptance: wireguard peer=warp connects standalone over IPv4 and
//! IPv6 against a real boringtun responder, carries traffic, stops cleanly.
//! Unreachable transport reports its name + actionable cause.

use qcore_core::session::net::{root_dialer, FamilyPolicy};
use qcore_transport_api::{HopConfig, HopFactory};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tests_conformance::testutil::closed_port;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport_wireguard::test_support::{generate_keypair, WgResponder};

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn roundtrip(ip: IpAddr) {
    let _ = qcore_transports::linked_kinds();
    let (c_sk, c_pk) = generate_keypair();
    let (s_sk, s_pk) = generate_keypair();
    let responder = WgResponder::spawn(ip, s_sk, c_pk).await.unwrap();

    let mut cfg = HopConfig::new("wireguard");
    cfg.fields.insert("hop_id".into(), "wg-test-0".into());
    cfg.fields.insert("peer".into(), "warp".into());
    cfg.fields
        .insert("endpoint".into(), responder.addr.to_string());
    cfg.fields.insert("private_key".into(), hex(&c_sk));
    cfg.fields.insert("peer_public_key".into(), hex(&s_pk));

    let carrier = root_dialer(FamilyPolicy::default(), Duration::from_secs(5));
    let hop = transport_wireguard::WireguardFactory
        .build(cfg, carrier)
        .await
        .expect("wireguard handshake over loopback");
    assert_eq!(
        hop.health(),
        qcore_transport_api::HopHealth::Healthy,
        "tunnel healthy"
    );

    // UDP egress through the tunnel.
    let flow = hop
        .dialer()
        .dial_udp(responder.addr)
        .await
        .expect("dial_udp");
    flow.send_to(b"hello-wg", responder.addr)
        .await
        .expect("send_to");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), flow.recv_from(&mut buf))
        .await
        .expect("echo arrives")
        .expect("recv_from");
    assert_eq!(&buf[..n], b"hello-wg");
    assert_eq!(from, responder.addr);

    // TCP egress through the tunnel.
    let mut stream = hop
        .dialer()
        .dial_tcp(responder.addr)
        .await
        .expect("dial_tcp");
    stream.write_all(b"ping-tcp").await.expect("write");
    let mut back = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-tcp");

    hop.stop().await.expect("clean stop");
}

#[tokio::test]
async fn wireguard_ipv4() {
    roundtrip(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn wireguard_ipv6() {
    roundtrip(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
}

/// Streaming regression: a sustained bulk transfer through the SOCKS proxy
/// and the WireGuard hop must complete, not stall.
///
/// Every other test writes one chunk and waits for its echo before the next
/// (one datagram in flight), so it never exercised the pipeline under
/// load. Streaming (writer independent of reader) stalled within ~64 KiB:
/// one side of the path fell behind and lost an in-order DATA frame, and
/// the receive cursor parks on a missing seq forever — this carrier has no
/// re-delivery. Asserts the full payload round-trips byte-exact within a
/// deadline and that nothing was dropped.
#[tokio::test]
async fn wireguard_streaming_bulk_does_not_stall() {
    use qcore_core::session::net::FamilyPolicy;
    use qcore_core::session::proxy::{serve_socks, PeerPolicy, RelayCounters};
    use std::sync::Arc;

    const PAYLOAD: usize = 8 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;

    let _ = qcore_transports::linked_kinds();
    let (c_sk, c_pk) = generate_keypair();
    let (s_sk, s_pk) = generate_keypair();
    let responder = WgResponder::spawn(IpAddr::V4(Ipv4Addr::LOCALHOST), s_sk, c_pk)
        .await
        .unwrap();

    let mut cfg = HopConfig::new("wireguard");
    cfg.fields.insert("hop_id".into(), "wg-stream-0".into());
    cfg.fields.insert("peer".into(), "warp".into());
    cfg.fields
        .insert("endpoint".into(), responder.addr.to_string());
    cfg.fields.insert("private_key".into(), hex(&c_sk));
    cfg.fields.insert("peer_public_key".into(), hex(&s_pk));

    let carrier = root_dialer(FamilyPolicy::default(), Duration::from_secs(5));
    let hop = transport_wireguard::WireguardFactory
        .build(cfg, carrier)
        .await
        .expect("wireguard handshake over loopback");
    let mut events = hop.events();

    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy binds");
    let proxy_addr = proxy.local_addr().expect("proxy addr");
    tokio::spawn(serve_socks(
        proxy,
        hop.dialer(),
        FamilyPolicy::default(),
        PeerPolicy::default(),
        Arc::new(RelayCounters::default()),
    ));

    let mut client = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .expect("connect proxy");
    // SOCKS5 no-auth CONNECT to the echo responder's address.
    client.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [0x05, 0x00]);
    let mut req = vec![0x05u8, 0x01, 0x00, 0x01];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&responder.addr.port().to_be_bytes());
    client.write_all(&req).await.expect("connect");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0x00, "proxy accepted the CONNECT");

    // Writer independent of reader: this is what overflows the lane.
    let (mut r, mut w) = client.into_split();
    let writer = tokio::spawn(async move {
        let chunk = vec![0xA5u8; CHUNK];
        let mut left = PAYLOAD;
        while left > 0 {
            let n = left.min(CHUNK);
            w.write_all(&chunk[..n]).await.expect("client write");
            left -= n;
        }
    });

    let mut back = vec![0u8; CHUNK];
    let mut got = 0usize;
    let deadline = Duration::from_secs(60);
    while got < PAYLOAD {
        let n = tokio::time::timeout(deadline, r.read(&mut back))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "streaming stalled at {got}/{PAYLOAD} bytes: an in-order \
                     frame never reached the reader and nothing recovered it"
                )
            })
            .expect("client read");
        assert!(n > 0, "proxy closed early at {got}/{PAYLOAD} bytes");
        assert_eq!(&back[..n], &vec![0xA5u8; n][..], "echo mismatch at {got}");
        got += n;
    }
    writer.await.expect("writer finishes");

    // Nothing may have been lost: the drop counter is the session report's
    // `dropped` field, so it must stay truthful (zero for a clean transfer).
    let mut lost = 0u64;
    while let Ok(ev) = events.try_recv() {
        if let qcore_transport_api::HopEvent::Congested { dropped, .. } = ev {
            lost = lost.max(dropped);
        }
    }
    assert_eq!(lost, 0, "a clean loopback transfer loses no frames");

    hop.stop().await.expect("clean stop");
}

#[tokio::test]
async fn unreachable_wireguard_names_transport_and_cause() {
    let _ = qcore_transports::linked_kinds();
    let (c_sk, _c_pk) = generate_keypair();
    let (_s_sk, s_pk) = generate_keypair();
    let dead = closed_port();
    let mut cfg = HopConfig::new("wireguard");
    cfg.fields.insert("hop_id".into(), "wg-dead-0".into());
    cfg.fields.insert("peer".into(), "warp".into());
    cfg.fields.insert("endpoint".into(), dead.to_string());
    cfg.fields.insert("private_key".into(), hex(&c_sk));
    cfg.fields.insert("peer_public_key".into(), hex(&s_pk));
    let carrier = root_dialer(FamilyPolicy::default(), Duration::from_secs(5));
    let err = match transport_wireguard::WireguardFactory
        .build(cfg, carrier)
        .await
    {
        Ok(_) => panic!("closed port must fail"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(msg.contains("wireguard"), "names transport: {msg}");
    assert!(
        msg.contains(&dead.to_string()) || msg.contains("timed out"),
        "actionable cause: {msg}"
    );
}
