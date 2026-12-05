//! Loopback test responder: a real boringtun peer over UDP that speaks the
//! real qcore channel framing. It stands in for a production qcore peer:
//! inbound DATA is dispatched into a real [`StreamTable`] (so the ACKs it
//! emits are the production ACKs), and its echo runs through a tracked
//! send window with retransmission — a fire-and-forget echo would lose one
//! datagram to the carrier and stall the client's receive cursor forever.

use boringtun::noise::{Tunn, TunnResult};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Generate a fresh keypair via the OS RNG. Returns (secret, public).
pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let mut sk = [0u8; 32];
    getrandom::fill(&mut sk).expect("rng");
    let secret = boringtun::x25519::StaticSecret::from(sk);
    let public = boringtun::x25519::PublicKey::from(&secret);
    (*secret.as_bytes(), *public.as_bytes())
}

/// A boringtun responder bound to loopback.
pub struct WgResponder {
    pub addr: SocketAddr,
    _task: tokio::task::JoinHandle<()>,
}

impl WgResponder {
    /// Spawn a responder for `private_key` accepting `peer_public_key`.
    pub async fn spawn(
        bind_ip: IpAddr,
        private_key: [u8; 32],
        peer_public_key: [u8; 32],
    ) -> std::io::Result<Self> {
        let bind = SocketAddr::new(bind_ip, 0);
        // Same uplink sizing as the production pump (see
        // `UPLINK_RCVBUF`): a loopback kernel buffer that holds ~8 tunnel
        // datagrams turns any bulk-echo test into a measurement of kernel
        // drops instead of the framing under test.
        let udp = Arc::new({
            let socket = socket2::Socket::new(
                match bind {
                    SocketAddr::V4(_) => socket2::Domain::IPV4,
                    SocketAddr::V6(_) => socket2::Domain::IPV6,
                },
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            let _ = socket.set_recv_buffer_size(crate::UPLINK_RCVBUF);
            socket.bind(&socket2::SockAddr::from(bind))?;
            socket.set_nonblocking(true)?;
            tokio::net::UdpSocket::from_std(socket.into())?
        });
        let addr = udp.local_addr()?;
        let tunnel = Arc::new(Mutex::new(Tunn::new(
            boringtun::x25519::StaticSecret::from(private_key),
            boringtun::x25519::PublicKey::from(peer_public_key),
            None,
            None,
            0,
            None,
        )));
        // The peer's (roaming) source address, shared with the sender.
        let peer_addr = Arc::new(Mutex::new(None::<SocketAddr>));
        let task = tokio::spawn(async move {
            // Reused buffers, allocated once per responder — never per
            // packet (the old loop zeroed three 64K buffers per datagram,
            // adding noise to loopback timing gates).
            let mut buf = vec![0u8; 65535];
            let mut plain = vec![0u8; 65535];
            let streams = Arc::new(crate::stream::StreamTable::new_with_side(
                crate::stream::StreamSide::Responder,
            ));
            let sender: crate::stream::SendFrame = Arc::new(TunnelSender::new(
                tunnel.clone(),
                udp.clone(),
                peer_addr.clone(),
            ));
            // Lost-ACK recovery, same as a production hop.
            let _ack_task = streams.start_acks(sender.clone());
            // Echo send state per stream id (the client's odd ids), the
            // lane we read to echo from, and the next echo seq. The
            // client's ACKs advance each window through
            // `dispatch_with_acks`'s ACK arm (the lane's `send` side).
            let mut echo_lanes: HashMap<
                u32,
                (
                    Arc<Mutex<crate::stream::SendState>>,
                    tokio::sync::mpsc::Receiver<crate::stream::StreamMsg>,
                ),
            > = HashMap::new();
            let mut echo_next: HashMap<u32, u32> = HashMap::new();
            let mut tick = tokio::time::interval(crate::stream::RETRANSMIT_TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    recvd = udp.recv_from(&mut buf) => {
                        let Ok((n, src)) = recvd else { break };
                        // Roaming: a valid packet from a new source moves the peer.
                        *peer_addr.lock().unwrap() = Some(src);
                        ingest(
                            Ingest {
                                tunnel: &tunnel,
                                streams: &streams,
                                sender: &sender,
                                udp: &udp,
                                plain: &mut plain,
                                echo_lanes: &mut echo_lanes,
                                echo_next: &mut echo_next,
                            },
                            &mut buf[..n],
                            src,
                        )
                        .await;
                        // Kernel-buffer drain (see UPLINK_RCVBUF): one
                        // datagram per loop iteration cannot keep up with a
                        // client's egress burst.
                        for _ in 0..crate::INGRESS_DRAIN_BURST {
                            let Ok((n, src)) = udp.try_recv_from(&mut buf) else { break };
                            ingest(
                                Ingest {
                                    tunnel: &tunnel,
                                    streams: &streams,
                                    sender: &sender,
                                    udp: &udp,
                                    plain: &mut plain,
                                    echo_lanes: &mut echo_lanes,
                                    echo_next: &mut echo_next,
                                },
                                &mut buf[..n],
                                src,
                            )
                            .await;
                        }
                    }
                    _ = tick.tick() => {
                        // Echo retransmission (Go-Back-N over the windows the
                        // client's ACKs advance): every stream with an
                        // unacked, timed-out window resends it.
                        for (id, (state, _)) in echo_lanes.iter() {
                            let (base, chunks) = {
                                let mut s = state.lock().unwrap();
                                if s.queue.is_empty()
                                    || s.last_progress.elapsed()
                                        < crate::stream::RETRANSMIT_TIMEOUT
                                {
                                    continue;
                                }
                                s.last_progress = Instant::now();
                                (s.base, s.queue.iter().cloned().collect::<Vec<_>>())
                            };
                            for (i, chunk) in chunks.iter().enumerate() {
                                let seq = base.wrapping_add(i as u32);
                                let frame = crate::stream::data_frame_for(*id, seq, chunk);
                                let _ = sender.try_send_frame(frame);
                            }
                        }
                    }
                }
            }
        });
        Ok(WgResponder { addr, _task: task })
    }
}

/// Frame sender for the responder's side of the tunnel: IP-wrap and
/// boringtun-encrypt, then send to the (roaming) peer address.
/// Best-effort throughout: the peer's retransmit recovers a dropped frame.
struct TunnelSender {
    tunnel: Arc<Mutex<Tunn>>,
    udp: Arc<tokio::net::UdpSocket>,
    peer: Arc<Mutex<Option<SocketAddr>>>,
}

impl TunnelSender {
    fn new(
        tunnel: Arc<Mutex<Tunn>>,
        udp: Arc<tokio::net::UdpSocket>,
        peer: Arc<Mutex<Option<SocketAddr>>>,
    ) -> Self {
        TunnelSender { tunnel, udp, peer }
    }
}

#[async_trait::async_trait]
impl crate::stream::FrameSender for TunnelSender {
    async fn send_frame(&self, frame: Vec<u8>) -> Result<(), crate::HopError> {
        self.try_send_frame(frame)
    }
    fn try_send_frame(&self, frame: Vec<u8>) -> Result<(), crate::HopError> {
        let Some(peer) = *self.peer.lock().unwrap() else {
            return Err(crate::HopError::transport("wg-responder", "no peer yet"));
        };
        let packet = crate::stream::wrap_ip(&frame);
        let mut enc = vec![0u8; 65535];
        if let TunnResult::WriteToNetwork(pkt) =
            self.tunnel.lock().unwrap().encapsulate(&packet, &mut enc)
        {
            let _ = self.udp.try_send_to(pkt, peer);
        }
        Ok(())
    }
    fn congestion_waiter(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'static>> {
        Box::pin(async {})
    }
}

/// Decrypt one datagram, dispatch it into the real table (the ACKs that
/// produces ride the sender), and echo delivered DATA back on the same
/// stream id through a tracked send window.
struct Ingest<'a> {
    tunnel: &'a Arc<Mutex<Tunn>>,
    streams: &'a Arc<crate::stream::StreamTable>,
    sender: &'a crate::stream::SendFrame,
    udp: &'a tokio::net::UdpSocket,
    plain: &'a mut [u8],
    echo_lanes: &'a mut HashMap<
        u32,
        (
            Arc<Mutex<crate::stream::SendState>>,
            tokio::sync::mpsc::Receiver<crate::stream::StreamMsg>,
        ),
    >,
    echo_next: &'a mut HashMap<u32, u32>,
}

async fn ingest(ctx: Ingest<'_>, datagram: &mut [u8], src: SocketAddr) {
    let Ingest {
        tunnel,
        streams,
        sender,
        udp,
        plain,
        echo_lanes,
        echo_next,
    } = ctx;
    let action = {
        let mut tunnel = tunnel.lock().unwrap();
        match tunnel.decapsulate(Some(src.ip()), datagram, plain) {
            TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                EchoAction::Data(data.to_vec())
            }
            TunnResult::WriteToNetwork(reply) => EchoAction::Send(reply.to_vec()),
            TunnResult::Done | TunnResult::Err(_) => EchoAction::None,
        }
    };
    match action {
        EchoAction::None => {}
        EchoAction::Send(bytes) => {
            // Handshake replies ride the raw socket directly: ordering
            // against channel data is boringtun's replay window, not ours.
            let _ = udp.try_send_to(&bytes, src);
        }
        EchoAction::Data(data) => {
            // Strip the IP envelope: dispatch consumes channel frames.
            let Some(frame) = crate::stream::unwrap_ip(&data) else {
                return;
            };
            let frame = frame.to_vec();
            // The peer's OPEN (or first DATA) gives this stream id a lane:
            // attach it once so `advance` has a live receiver to deliver
            // into and the ACK cursor actually moves.
            if frame.len() >= 5 {
                let id = u32::from_be_bytes(frame[1..5].try_into().expect("header"));
                if frame[0] == crate::stream::OPEN || frame[0] == crate::stream::DATA {
                    echo_lanes
                        .entry(id)
                        .or_insert_with(|| streams.attach_lane(id));
                }
            }
            // Dispatch produces the ACKs confirming the CLIENT's sends and
            // queues the payloads into the lane attached above. DGRAM is
            // best-effort (UDP semantics): echo the frame straight back, as
            // the pre-ACK double did, and skip the stream path.
            let is_dgram = frame.len() > 1 && frame[0] == crate::stream::DGRAM;
            for ack in crate::stream::dispatch_with_acks(streams, frame.clone()).expect("dispatch")
            {
                let _ = sender.try_send_frame(ack);
            }
            if is_dgram {
                let _ = sender.try_send_frame(frame);
                return;
            }
            // Echo whatever the lane delivered, through a tracked window
            // (the client's ACKs advance it).
            for (id, (state, lane)) in echo_lanes.iter_mut() {
                while let Ok(crate::stream::StreamMsg::Data(payload)) = lane.try_recv() {
                    if payload.is_empty() {
                        continue;
                    }
                    let seq = {
                        let mut s = state.lock().unwrap();
                        let next = echo_next.entry(*id).or_insert(0);
                        let seq = *next;
                        *next = next.wrapping_add(1);
                        s.queue.push_back(payload.clone());
                        if s.queue.len() == 1 {
                            s.last_progress = Instant::now();
                        }
                        seq
                    };
                    let frame = crate::stream::data_frame_for(*id, seq, &payload);
                    let _ = sender.try_send_frame(frame);
                }
            }
        }
    }
}

enum EchoAction {
    None,
    Send(Vec<u8>),
    Data(Vec<u8>),
}
