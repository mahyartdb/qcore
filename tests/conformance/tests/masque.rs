//! US1 acceptance: masque alpn=h3 and alpn=h2 each connect standalone over
//! IPv4 and IPv6 against loopback responders, carry traffic, stop cleanly.

use qcore_transport_api::{Dialer, HopConfig, HopFactory};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tests_conformance::testutil::closed_port;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport_masque::test_support::{H2Responder, QuinnResponder};

fn cert() -> (Vec<u8>, Vec<u8>) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    (key.cert.der().to_vec(), key.signing_key.serialize_der())
}

fn cfg_for(alpn: &str, endpoint: std::net::SocketAddr) -> HopConfig {
    let mut cfg = HopConfig::new("masque");
    cfg.fields
        .insert("hop_id".into(), format!("masque-{alpn}-0"));
    cfg.fields.insert("alpn".into(), alpn.into());
    cfg.fields.insert("endpoint".into(), endpoint.to_string());
    // h2 has no TLS layer: the verify flag is h3-only and the factory
    // fail-closes on it for alpn=h2.
    if alpn == "h3" {
        cfg.fields
            .insert("insecure_skip_verify".into(), "true".into());
    }
    cfg
}

fn root_carrier() -> std::sync::Arc<dyn Dialer> {
    qcore_core::session::net::root_dialer(
        qcore_core::session::net::FamilyPolicy::default(),
        Duration::from_secs(5),
    )
}

async fn roundtrip_h3(ip: IpAddr) {
    let _ = qcore_transports::linked_kinds();
    let (cert_der, key_der) = cert();
    let responder = QuinnResponder::spawn(ip, cert_der, key_der).await.unwrap();
    let hop = transport_masque::MasqueFactory
        .build(cfg_for("h3", responder.addr), root_carrier())
        .await
        .expect("masque h3 QUIC handshake over loopback");
    assert_eq!(hop.health(), qcore_transport_api::HopHealth::Healthy);

    let flow = hop
        .dialer()
        .dial_udp(responder.addr)
        .await
        .expect("dial_udp");
    flow.send_to(b"hello-h3", responder.addr)
        .await
        .expect("send_to");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), flow.recv_from(&mut buf))
        .await
        .expect("datagram echo arrives")
        .expect("recv_from");
    assert_eq!(&buf[..n], b"hello-h3");
    assert_eq!(from, responder.addr);

    let mut stream = hop
        .dialer()
        .dial_tcp(responder.addr)
        .await
        .expect("dial_tcp");
    stream.write_all(b"ping-h3").await.expect("write");
    let mut back = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("stream echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-h3");

    hop.stop().await.expect("clean stop");
}

async fn roundtrip_h2(ip: IpAddr) {
    let _ = qcore_transports::linked_kinds();
    let responder = H2Responder::spawn(ip).await.unwrap();
    let hop = transport_masque::MasqueFactory
        .build(cfg_for("h2", responder.addr), root_carrier())
        .await
        .expect("masque h2 handshake over loopback");
    assert_eq!(hop.health(), qcore_transport_api::HopHealth::Healthy);

    let flow = hop
        .dialer()
        .dial_udp(responder.addr)
        .await
        .expect("dial_udp");
    flow.send_to(b"hello-h2", responder.addr)
        .await
        .expect("send_to");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), flow.recv_from(&mut buf))
        .await
        .expect("datagram echo arrives")
        .expect("recv_from");
    assert_eq!(&buf[..n], b"hello-h2");
    assert_eq!(from, responder.addr);

    let mut stream = hop
        .dialer()
        .dial_tcp(responder.addr)
        .await
        .expect("dial_tcp");
    stream.write_all(b"ping-h2").await.expect("write");
    let mut back = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("stream echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-h2");

    hop.stop().await.expect("clean stop");
    // A stopped hop must not read green: tor and psiphon report `Stopped`,
    // and H3 reports its close reason. H2 has no liveness probe, but
    // "stopped" is a fact it always knows.
    assert_ne!(
        hop.health(),
        qcore_transport_api::HopHealth::Healthy,
        "a stopped masque-h2 hop must not report Healthy"
    );
}

#[tokio::test]
async fn masque_h3_ipv4() {
    roundtrip_h3(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn masque_h3_ipv6() {
    roundtrip_h3(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
}

/// Every UDP flow on an H3 hop rides the hop's one QUIC connection, so
/// every flow used to read the connection's single datagram queue itself:
/// whichever flow polled first consumed the other flow's reply and dropped
/// it (a dst it does not own). Replies must reach the flow that owns the
/// destination. Two flows, two destinations, each gets exactly its own.
#[tokio::test]
async fn masque_h3_udp_flows_do_not_consume_each_others_datagrams() {
    let _ = qcore_transports::linked_kinds();
    let (cert_der, key_der) = cert();
    let responder = QuinnResponder::spawn(IpAddr::V4(Ipv4Addr::LOCALHOST), cert_der, key_der)
        .await
        .unwrap();
    let hop = transport_masque::MasqueFactory
        .build(cfg_for("h3", responder.addr), root_carrier())
        .await
        .expect("masque h3 QUIC handshake over loopback");

    let a_dst: std::net::SocketAddr = "127.0.0.1:53".parse().unwrap();
    let b_dst: std::net::SocketAddr = "127.0.0.2:53".parse().unwrap();
    let dialer = hop.dialer();
    let flow_a = dialer.dial_udp(a_dst).await.expect("dial_udp a");
    let flow_b = dialer.dial_udp(b_dst).await.expect("dial_udp b");

    flow_a.send_to(b"for-a", a_dst).await.expect("send_to a");
    flow_b.send_to(b"for-b", b_dst).await.expect("send_to b");

    // Both readers poll the hop's inbound datagrams concurrently: each
    // echo must land on the flow that sent it. Pre-fix the two flows raced
    // for one queue, so one swallowed the other's reply and that flow's
    // read timed out.
    let recv = |flow: Box<dyn qcore_transport_api::UdpFlow>, label: &'static str| async move {
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), flow.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("flow {label} receives its own echo"))
            .expect("recv_from");
        (buf[..n].to_vec(), from)
    };
    let (got_a, got_b) = tokio::join!(recv(flow_a, "A"), recv(flow_b, "B"));
    assert_eq!(
        got_a,
        (b"for-a".to_vec(), a_dst),
        "flow A gets its own reply"
    );
    assert_eq!(
        got_b,
        (b"for-b".to_vec(), b_dst),
        "flow B gets its own reply"
    );

    hop.stop().await.expect("clean stop");
}

#[tokio::test]
async fn masque_h2_ipv4() {
    roundtrip_h2(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn masque_h2_ipv6() {
    roundtrip_h2(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn unreachable_masque_names_transport_and_cause() {
    let _ = qcore_transports::linked_kinds();
    let dead = closed_port();
    let hop = transport_masque::MasqueFactory
        .build(cfg_for("h3", dead), root_carrier())
        .await;
    let err = match hop {
        Ok(_) => panic!("closed port must fail"),
        Err(e) => e,
    };
    let msg = err.to_string();
    assert!(msg.contains("masque"), "names transport: {msg}");
}
