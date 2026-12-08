//! Psiphon sidecar integration tests (US1 T036/T042): spawn, readiness,
//! stdin secrets (never argv), timeouts, restart caps, hop dial-through,
//! teardown. Uses the in-crate `fake-sidecar` binary.

use qcore_transport_api::{HopConfig, HopFactory};
use qcore_transport_psiphon::supervisor::{SidecarConfig, SidecarSecret, SidecarSupervisor};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport_mock::stub_peer::StubPeer;

fn fake_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fake-sidecar"))
}

fn base_config() -> SidecarConfig {
    let mut cfg = SidecarConfig::new(fake_bin());
    cfg.ready_timeout = Duration::from_secs(10);
    cfg
}

#[tokio::test]
async fn spawn_reports_ready_and_secret_arrives_on_stdin() {
    // Two stdin proofs, one per sidecar generation:
    // 1. Hand-spawned fake sidecar: SECRET_LEN on stderr (direct write).
    // 2. Supervisor-spawned sidecar WITH cfg.secret set: the supervisor's
    //    own stdin delivery is exercised (never the test's hand) — the fake
    //    reports the total stdin byte count to a file on EOF, and teardown
    //    closes the pipe, so the file shows the secret arrived.
    let mut cfg = base_config();
    cfg.secret = Some(SidecarSecret {
        payload: b"sidecar-secret-token".to_vec(),
    });
    let sup = SidecarSupervisor::new(cfg);
    let mut running = sup.spawn().await.expect("ready handshake");
    assert!(running.is_running());
    // The fake sidecar reports SECRET_LEN on stderr when the secret arrives
    // on stdin; the supervisor nulls stderr, so prove delivery directly:
    let mut child = tokio::process::Command::new(fake_bin())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use tokio::io::AsyncBufReadExt;
    let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = tokio::time::timeout(Duration::from_secs(10), out.next_line())
        .await
        .expect("ready line")
        .expect("stdout")
        .expect("line");
    assert!(ready.starts_with("QCORE_SIDECAR_READY socks5="));
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"direct-secret\n")
        .await
        .unwrap();
    // Give it a moment, then kill and inspect stderr.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = child.kill().await;
    let output = child.wait_with_output().await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("SECRET_LEN=13"),
        "secret arrived via stdin, never argv: {stderr}"
    );

    // Supervisor-delivered secret: a fresh fake sidecar asks for the stdin
    // report; the supervisor (cfg.secret above) writes the payload + \n in
    // one write-all, and the fake reports the delivered byte count as soon
    // as the line lands. Polled until the file appears — no fixed sleep
    // (slow spawns race).
    let report = std::env::temp_dir().join(format!(
        "qcore-sidecar-stdin-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_file(&report);
    let mut sup_cfg = base_config();
    sup_cfg.args = vec![format!("--report-stdin-len={}", report.display())];
    sup_cfg.secret = Some(SidecarSecret {
        payload: b"supervisor-delivered-secret".to_vec(),
    });
    let sup2 = SidecarSupervisor::new(sup_cfg);
    let sup_running = sup2.spawn().await.expect("supervisor ready handshake");
    // Payload + newline must arrive on the sidecar's stdin via the
    // supervisor's write-once delivery (supervisor.rs stdin branch).
    let len = wait_for_stdin_report(&report).await;
    assert_eq!(
        len, 28,
        "supervisor delivered payload+newline on stdin (never argv)"
    );
    sup_running.teardown().await;
    running.teardown().await;
}

/// Poll for the stdin-length report file until the fake sidecar writes it
/// (as soon as the supervisor's secret line lands) or the deadline passes.
async fn wait_for_stdin_report(path: &std::path::Path) -> u64 {
    let t0 = std::time::Instant::now();
    loop {
        if t0.elapsed() > Duration::from_secs(10) {
            panic!("stdin report never written to {}", path.display());
        }
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(n) = text.trim().parse::<u64>() {
                return n;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The supervisor used to drop the stdout pipe's read end the moment it
/// saw READY. A sidecar that logs to stdout after announcing readiness —
/// production clients do — then hit a broken pipe on its next line; a
/// Rust sidecar panics there and dies mid-serve. The pipe must stay
/// drained for the sidecar's whole life.
#[tokio::test]
async fn sidecar_logging_after_ready_stays_alive() {
    let mut cfg = base_config();
    cfg.args = vec!["--log-after-ready".into()];
    let sup = SidecarSupervisor::new(cfg);
    let mut running = sup.spawn().await.expect("ready handshake");
    // Plenty of time for many post-READY log lines to have been written.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        running.is_running(),
        "a sidecar that logs after READY must not die of a closed stdout pipe"
    );
    running.teardown().await;
}

/// Secret delivery on stdin had no deadline: it ran before the readiness
/// timer existed, so a sidecar that did not read stdin yet plus a secret
/// larger than the pipe buffer parked `spawn` forever — the readiness
/// timeout never started. Delivery is bounded by the same deadline.
///
/// On a platform whose pipe write parks until the child reads (Linux),
/// this fails closed at the deadline naming the delivery. On Windows the
/// pipe write resolves on its own after ~1.25 s with the child never
/// reading (measured; independent of either deadline below), so there the
/// test guards the bound rather than proving it.
#[tokio::test]
async fn stdin_secret_delivery_is_bounded_by_the_ready_timeout() {
    let mut cfg = base_config();
    // Reads stdin 30 s from now: the supervisor's write can only complete
    // on its own deadline (where the pipe stalls).
    cfg.args = vec!["--read-stdin-after-ms=30000".into()];
    cfg.ready_timeout = Duration::from_secs(1);
    // Far past any pipe buffer (64 KiB), so where the pipe is bounded the
    // write cannot complete until the child reads.
    cfg.secret = Some(SidecarSecret {
        payload: vec![b'k'; 1024 * 1024],
    });
    let sup = SidecarSupervisor::new(cfg);
    // Deadline + generous margin, far below the child's 30 s read delay:
    // an unbounded delivery would still be parked here.
    let spawned = tokio::time::timeout(Duration::from_secs(10), sup.spawn()).await;
    match spawned {
        Ok(Ok(running)) => {
            // The pipe took the secret without the child reading (Windows).
            running.teardown().await;
        }
        Ok(Err(e)) => assert!(
            e.contains("stdin secret delivery") && e.contains("timed out"),
            "a stalled delivery fails closed naming itself: {e}"
        ),
        Err(_) => panic!("stdin secret delivery hung past its deadline (no bound)"),
    }
}

#[tokio::test]
async fn no_ready_line_times_out_fail_closed() {
    let mut cfg = base_config();
    cfg.args = vec!["--no-ready".into()];
    cfg.ready_timeout = Duration::from_secs(1);
    let sup = SidecarSupervisor::new(cfg);
    let err = match sup.spawn().await {
        Ok(_) => panic!("must time out"),
        Err(e) => e,
    };
    assert!(err.contains("timed out"), "named cause: {err}");
}

#[tokio::test]
async fn missing_executable_fails_closed_naming_sidecar() {
    let cfg = SidecarConfig::new(PathBuf::from("/nonexistent/psiphon-client-xyz"));
    let sup = SidecarSupervisor::new(cfg);
    let err = match sup.spawn().await {
        Ok(_) => panic!("must fail"),
        Err(e) => e,
    };
    assert!(err.contains("psiphon-client-xyz"), "names sidecar: {err}");
}

#[tokio::test]
async fn restart_cap_exhaustion_fails_closed_naming_bound() {
    let mut cfg = base_config();
    cfg.args = vec!["--die-after-ms=100".into()];
    cfg.max_restarts = 0;
    let sup = SidecarSupervisor::new(cfg);
    let mut running = sup.spawn().await.expect("initial ready");
    // Death is awaited (polled), not fixed-slept: the 100 ms death timer
    // races slow spawns, and a fixed sleep either overshoots or undershoots.
    let t0 = std::time::Instant::now();
    while running.is_running() {
        if t0.elapsed() > Duration::from_secs(15) {
            panic!("sidecar never died");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let err = sup
        .ensure_running(&mut running)
        .await
        .expect_err("cap exhausted");
    assert!(err.contains("restart cap"), "names bound: {err}");
    assert!(err.contains("fail closed"), "fail-closed: {err}");
}

#[tokio::test]
async fn revive_within_budget_gets_new_ready_sidecar() {
    // Death awaited (not slept) so the revive lands within milliseconds of
    // death, with the full fresh window left; the revived sidecar must
    // actually serve — the same socks round-trip its sibling
    // `revived_sidecar_serves_traffic` asserts (a revival that flips
    // is_running without serving is a dead revival path).
    let stub = StubPeer::bind("dual").await.unwrap();
    let tcp_dst = stub.tcp_addr(false).unwrap();
    let mut cfg = base_config();
    cfg.args = vec!["--die-after-ms=100".into()];
    cfg.max_restarts = 2;
    let sup = SidecarSupervisor::new(cfg);
    let mut running = sup.spawn().await.expect("initial ready");
    let t0 = std::time::Instant::now();
    while running.is_running() {
        if t0.elapsed() > Duration::from_secs(15) {
            panic!("sidecar never died");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sup.ensure_running(&mut running)
        .await
        .expect("revive within budget");
    assert!(running.is_running());
    // The revived generation serves traffic through its socks port.
    let addr = running.socks_addr();
    let mut stream = qcore_transport_psiphon::socks::socks_connect(addr, tcp_dst)
        .await
        .expect("revived sidecar serves");
    stream.write_all(b"ping-rv2").await.expect("write");
    let mut back = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-rv2");
    running.teardown().await;
}

#[tokio::test]
async fn revived_sidecar_serves_traffic() {
    // The old revive test only checked `is_running`: a revived sidecar must
    // actually serve (this caught a dead revival path). Generous death timer
    // (5 s) with death awaited (not slept) so the post-revive dial always
    // lands inside a fresh window, even with slow spawns under load.
    let stub = StubPeer::bind("dual").await.unwrap();
    let tcp_dst = stub.tcp_addr(false).unwrap();
    let mut cfg = base_config();
    cfg.args = vec!["--die-after-ms=5000".into()];
    cfg.max_restarts = 2;
    let sup = SidecarSupervisor::new(cfg);
    let mut running = sup.spawn().await.expect("initial ready");
    let t0 = std::time::Instant::now();
    while running.is_running() {
        if t0.elapsed() > Duration::from_secs(15) {
            panic!("sidecar never died");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sup.ensure_running(&mut running)
        .await
        .expect("revive within budget");
    let addr = running.socks_addr();
    let mut stream = qcore_transport_psiphon::socks::socks_connect(addr, tcp_dst)
        .await
        .expect("revived sidecar serves");
    stream.write_all(b"ping-rev").await.expect("write");
    let mut back = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-rev");
    running.teardown().await;
}

#[tokio::test]
async fn psiphon_hop_dials_through_sidecar() {
    let _ = qcore_transports::linked_kinds();
    let stub = StubPeer::bind("dual").await.unwrap();
    let tcp_dst = stub.tcp_addr(false).unwrap();
    let udp_dst = stub.udp_addrs[0];

    let mut cfg = HopConfig::new("psiphon");
    cfg.fields.insert("hop_id".into(), "psiphon-test-0".into());
    cfg.fields
        .insert("sidecar_path".into(), fake_bin().display().to_string());
    let carrier = qcore_core::session::net::root_dialer(
        qcore_core::session::net::FamilyPolicy::default(),
        Duration::from_secs(5),
    );
    let hop = qcore_transport_psiphon::PsiphonFactory
        .build(cfg, carrier)
        .await
        .expect("sidecar hop builds");
    assert_eq!(hop.health(), qcore_transport_api::HopHealth::Healthy);

    // TCP through the sidecar SOCKS to the stub echo.
    let mut stream = hop.dialer().dial_tcp(tcp_dst).await.expect("dial_tcp");
    stream.write_all(b"ping-psi").await.expect("write");
    let mut back = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-psi");

    // UDP through the sidecar associate to the stub echo.
    let flow = hop.dialer().dial_udp(udp_dst).await.expect("dial_udp");
    flow.send_to(b"hello-psi", udp_dst).await.expect("send");
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), flow.recv_from(&mut buf))
        .await
        .expect("echo arrives")
        .expect("recv");
    assert_eq!(&buf[..n], b"hello-psi");
    assert_eq!(from, udp_dst);

    hop.stop().await.expect("clean stop");
    // Teardown killed the sidecar: dialing now fails (connection refused).
    assert!(hop.dialer().dial_tcp(tcp_dst).await.is_err());
}

/// Poll health until the sidecar reads Stopped (death observed) or the
/// timeout elapses. Death timers run from process start, so fixed sleeps
/// race slow spawns under load; polling dials within milliseconds of death
/// and leaves the full fresh window for the revived sidecar.
async fn wait_until_stopped(hop: &std::sync::Arc<dyn qcore_transport_api::RunningHop>) {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(15) {
        if hop.health() == qcore_transport_api::HopHealth::Stopped {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("sidecar never read Stopped");
}

#[tokio::test]
async fn hop_revives_dying_sidecar_within_budget() {
    let _ = qcore_transports::linked_kinds();
    let stub = StubPeer::bind("dual").await.unwrap();
    let tcp_dst = stub.tcp_addr(false).unwrap();

    let mut cfg = HopConfig::new("psiphon");
    cfg.fields
        .insert("hop_id".into(), "psiphon-revive-0".into());
    cfg.fields
        .insert("sidecar_path".into(), fake_bin().display().to_string());
    cfg.fields
        .insert("sidecar_args".into(), "--die-after-ms=3000".into());
    let carrier = qcore_core::session::net::root_dialer(
        qcore_core::session::net::FamilyPolicy::default(),
        Duration::from_secs(5),
    );
    let hop = qcore_transport_psiphon::PsiphonFactory
        .build(cfg, carrier)
        .await
        .expect("sidecar hop builds");
    // Death observed via health (not stale Healthy), polled so the dial
    // lands within milliseconds of death: death timers run from process
    // start, and fixed sleeps race slow spawns under load.
    wait_until_stopped(&hop).await;
    // The next dial revives transparently within the restart budget.
    let mut stream = hop.dialer().dial_tcp(tcp_dst).await.expect("revived dial");
    stream.write_all(b"ping-revive").await.expect("write");
    let mut back = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("echo arrives")
        .expect("read");
    assert_eq!(&back, b"ping-revive");
    assert_eq!(hop.health(), qcore_transport_api::HopHealth::Healthy);
    hop.stop().await.expect("clean stop");
}

#[tokio::test]
async fn hop_fails_closed_after_restart_cap() {
    let _ = qcore_transports::linked_kinds();
    let stub = StubPeer::bind("dual").await.unwrap();
    let tcp_dst = stub.tcp_addr(false).unwrap();

    let mut cfg = HopConfig::new("psiphon");
    cfg.fields.insert("hop_id".into(), "psiphon-cap-0".into());
    cfg.fields
        .insert("sidecar_path".into(), fake_bin().display().to_string());
    cfg.fields
        .insert("sidecar_args".into(), "--die-after-ms=100".into());
    let carrier = qcore_core::session::net::root_dialer(
        qcore_core::session::net::FamilyPolicy::default(),
        Duration::from_secs(5),
    );
    let hop = qcore_transport_psiphon::PsiphonFactory
        .build(cfg, carrier)
        .await
        .expect("sidecar hop builds");
    // Each dial finds a fresh corpse and burns one restart (budget 3):
    // the 4th dial must fail naming the cap, and health stays Stopped.
    // Deaths are awaited (not fixed-slept) so slow spawns cannot eat the
    // post-revive window and flake the dials.
    let mut saw_cap = false;
    for _ in 0..5 {
        wait_until_stopped(&hop).await;
        match hop.dialer().dial_tcp(tcp_dst).await {
            Ok(_) => {}
            Err(e) if e.message.contains("restart cap") => {
                saw_cap = true;
                break;
            }
            Err(e) => panic!("unexpected dial failure: {e:?}"),
        }
    }
    assert!(saw_cap, "exhaustion names the restart cap");
    assert_eq!(hop.health(), qcore_transport_api::HopHealth::Stopped);
    hop.stop().await.expect("idempotent stop");
}

#[test]
fn secret_debug_never_leaks() {
    let s = SidecarSecret {
        payload: b"top-secret-bytes".to_vec(),
    };
    assert!(!format!("{s:?}").contains("top-secret"));
    // Length is a side channel: the format is exactly `<redacted>`.
    assert_eq!(format!("{s:?}"), "<redacted>");
}
