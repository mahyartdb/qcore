//! Tunnel-channel framing (TCP streams + UDP datagrams inside WireGuard
//! transport-data payloads).
//!
//! WireGuard carries IP packets, so every frame rides as the payload of a
//! minimal IPv4 packet (20-byte header, IP protocol 253 experimental,
//! correct total length + checksum). This is real IP framing, not a bypass:
//! a future TUN host integration routes these packets as-is.
//!
//! Inner frame format (all multi-byte integers big-endian):
//! - OPEN  `[0x01][stream u32][dst_len u8][dst "ip:port" utf8]`
//! - DATA  `[0x02][stream u32][seq u32][payload]`
//! - FIN   `[0x03][stream u32]`
//! - DGRAM `[0x04][dst_len u8][dst "ip:port" utf8][payload]`
//! - ACK   `[0x05][stream u32][cum u32]` — cum = next in-order seq the
//!   sender of this frame expects, i.e. every DATA seq < cum was received.
//!
//! Delivery is in-order per stream, and DATA is reliable end-to-end between
//! qcore peers (Go-Back-N on cumulative ACKs): the sender keeps a bounded
//! unacked window ([`SEND_WINDOW`]) and re-sends all of it when no ACK has
//! advanced it for [`RETRANSMIT_TIMEOUT`]; the receiver ACKs the next
//! in-order seq it expects ([`ACK_EVERY`] frames and when its lane drains,
//! repeated by a timer so a lost ACK cannot stall the sender). A lost
//! datagram therefore costs one retransmit timeout instead of stalling the
//! stream forever — the pre-ACK design died at the first carrier drop,
//! which deadlocked every streaming transfer. The framing only ever runs
//! qcore↔qcore (the peer must parse these frames), so there is nothing to
//! negotiate: both ends of a tunnel are built from this crate. Foreign
//! WireGuard peers never see this layer. Duplicate DATA (a retransmission
//! of something already delivered) is ignored, never counted as loss.
//!
//! Reliability scope: DATA only. DGRAM stays best-effort (UDP-like). FIN
//! is sent only once the writer's unacked window is empty, because the
//! receiver tears its lane down on FIN and would discard any DATA that
//! arrived after it; `poll_shutdown` therefore parks until the last ACK.

#[cfg(test)]
use std::sync::atomic::AtomicBool;

use bytes::Bytes;
use qcore_transport_api::{ByteStream, HopError, HopEvent};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    atomic::{AtomicU32, AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Instant;

pub(crate) const OPEN: u8 = 0x01;
pub(crate) const DATA: u8 = 0x02;
const FIN: u8 = 0x03;
pub(crate) const DGRAM: u8 = 0x04;
const ACK: u8 = 0x05;

/// Unacked DATA frames a sender may have in flight per stream. Also the
/// retransmit unit (Go-Back-N): a timeout re-sends the whole window, and a
/// receiver that already buffered part of it discards the duplicates. Must
/// stay below [`REORDER_WINDOW`] so a full window of out-of-order frames
/// always fits the receiver's reorder buffer.
const SEND_WINDOW: usize = 64;

/// How long the sender waits for ACK progress before re-sending its
/// unacked window. Loopback RTT is well under a millisecond and a WAN RTT
/// is a few hundred, so 25 ms recovers a loopback drop in a few ticks
/// without spurious resends on a slow path (a resend is discarded, not
/// harmful).
pub(crate) const RETRANSMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(25);

/// The receiver ACKs after this many in-order DATA frames (and whenever
/// its lane drains, and on a repeat timer): few enough to be cheap on a
/// fast link, frequent enough that one lost ACK costs one timer tick.
const ACK_EVERY: u32 = 16;

/// How often a receiver with an open, un-ACKed position repeats its ACK.
/// Covers a lost ACK and a sender that retransmits after a stall.
const ACK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

/// Per-stream in-order lane cap (#12 queue decision: bounded-block). Matches
/// the reorder window below (1024 seqs): a reader more than a full window
/// behind is congested, not merely slow. Overflow drops (never blocks — the
/// dispatch path is sync and holds the table lock) and counts into
/// [`StreamTable::stream_drops`], surfaced as [`HopEvent::Congested`].
pub const STREAM_QUEUE_CAP: usize = 1024;

/// Reorder window in sequence numbers: a DATA chunk ahead of the in-order
/// cursor by less than this is buffered pending its predecessors; at or
/// beyond this it can never be re-ordered into place (the cursor advances
/// only via contiguous delivery) and the chunk is dropped — counted as
/// congestion (finding 4).
const REORDER_WINDOW: u32 = 1024;

/// Which end of the WireGuard handshake this table dials from. Stream ids
/// are `u32` split into two disjoint spaces by parity so both ends can dial
/// outward through one tunnel without collision (finding 3):
///
/// - the handshake **initiator** allocates local ids `1, 3, 5, …` (odd);
/// - the handshake **responder** allocates local ids `2, 4, 6, …` (even);
/// - the remote end's ids are the complementary space.
///
/// Invariant: an inbound OPEN never names a locally allocated id — the peer
/// allocates only from its own space. `dispatch` enforces this fail-closed:
/// a remote OPEN in our space is rejected and counted
/// ([`StreamTable::rejected_opens`]), never inserted over a local lane.
/// `u32` arithmetic with step 2 preserves parity through wrapping
/// (…, 4294967295, 1, … odd; …, 4294967294, 0, … even).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSide {
    /// We initiated the WireGuard handshake (the only mode
    /// [`crate::WireguardFactory`] builds).
    Initiator,
    /// We answered the handshake (test responders, future server use).
    Responder,
}

/// Cap on concurrent streams per table: lanes are individually bounded
/// (1024 + 1024-seq window) but the id space is a full u32, so one
/// malicious/buggy authenticated peer opening streams without FIN could grow
/// memory without bound. Past the cap, new OPENs are dropped and counted
/// (fail-closed backpressure, observable as `Congested`).
pub const MAX_STREAMS: usize = 1024;

/// IP protocol number carrying tunnel-channel frames (RFC 3692 experimental).
pub const CHANNEL_IP_PROTO: u8 = 253;

/// Wrap a channel frame in a minimal IPv4 packet for the tunnel.
///
/// Built with `extend` (never `vec![0u8; len]`): the payload region is
/// overwritten immediately after allocation, so pre-zeroing it is a wasted
/// pass over up to MTU bytes per packet (#15 perf batch).
pub fn wrap_ip(frame: &[u8]) -> Vec<u8> {
    let total = (20 + frame.len()) as u16;
    let mut pkt = Vec::with_capacity(20 + frame.len());
    pkt.extend_from_slice(&[0x45, 0x00]); // version 4, IHL 5, DSCP 0
    pkt.extend_from_slice(&total.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, CHANNEL_IP_PROTO]);
    // Header checksum over the first 20 bytes with the checksum field zero.
    // Checksum field lives at bytes 10..12; compute after src/dst are set.
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    pkt.extend_from_slice(&[10, 0, 0, 2]); // src (cosmetic pre-TUN)
    pkt.extend_from_slice(&[10, 0, 0, 1]); // dst (cosmetic pre-TUN)
    let sum: u32 = pkt[..20]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    let mut sum = sum;
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!sum as u16).to_be_bytes());
    pkt.extend_from_slice(frame);
    pkt
}

/// Strip the IPv4 envelope. Returns None for non-channel packets (which a
/// TUN integration would route instead of dispatching here).
pub fn unwrap_ip(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != CHANNEL_IP_PROTO {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if packet.len() < ihl {
        return None;
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = total.min(packet.len());
    if end < ihl {
        return None;
    }
    Some(&packet[ihl..end])
}
pub type SendFrame = Arc<dyn FrameSender>;

/// Async frame sender: encrypt-and-queue with backpressure (#12 queue
/// decision: bounded-block egress). `send_frame` awaits queue space;
/// `try_send_frame` fails fast with [`HopError::overloaded`] (retryable);
/// `congestion_waiter` resolves when space frees so `poll_write` can park
/// its waker without busy-spinning. WG-internal trait (not the
/// transport-api boundary), so growing it needs no version window.
#[async_trait::async_trait]
pub trait FrameSender: Send + Sync {
    async fn send_frame(&self, frame: Vec<u8>) -> Result<(), HopError>;
    fn try_send_frame(&self, frame: Vec<u8>) -> Result<(), HopError>;
    /// Resolves when the egress queue has space (already ready when it
    /// does). `'static` so `poll_write` can hand it to a spawned waiter:
    /// at most one waiter task per `Poll::Pending`, created only on a full
    /// queue.
    fn congestion_waiter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
}

pub(crate) enum StreamMsg {
    /// One in-order payload chunk. `Bytes` (not `Vec<u8>`): the dispatch
    /// path hands over its owned frame buffer zero-copy (`Bytes::from`)
    /// and slices the header off by refcount, so queueing never copies.
    /// Cloning a chunk for fan-out would be a refcount bump, not a copy.
    Data(Bytes),
    Fin,
}

struct StreamEntry {
    tx: tokio::sync::mpsc::Sender<StreamMsg>,
    /// Next sequence number the reader expects.
    expect: u32,
    pending: BTreeMap<u32, Bytes>,
    /// The IN-ORDER chunk a `Full` lane could not take. Held (one slot,
    /// bounded) instead of dropped: a slow reader is congestion, not loss,
    /// and nothing on this carrier re-delivers. The reader re-queues it as
    /// soon as it frees a slot ([`StreamEntry::advance`]). `Some` always
    /// means the chunk's seq == `expect`.
    held: Option<Bytes>,
    /// In-order frames delivered since the last ACK. ACKs go out every
    /// [`ACK_EVERY`], so a fast stream does not pay one ACK per frame.
    since_ack: u32,
    /// Present only on streams THIS side opened: the unacked window an
    /// inbound ACK advances. `None` on inbound lanes (they only receive).
    send: Option<Arc<Mutex<SendState>>>,
}

impl StreamEntry {
    /// Deliver in-order chunks as far as the lane allows: `held` first (if
    /// any), then every contiguous successor in `pending`. Stops with the
    /// un-queueable chunk back in `held` — never loses it. Returns true if
    /// a chunk was held back (the congestion signal callers count).
    fn advance(&mut self) -> bool {
        loop {
            let next = match self.held.take() {
                Some(chunk) => chunk,
                None => match self.pending.remove(&self.expect) {
                    Some(chunk) => chunk,
                    None => return false,
                },
            };
            match self.tx.try_send(StreamMsg::Data(next)) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(StreamMsg::Data(chunk))) => {
                    self.held = Some(chunk);
                    return true;
                }
                // Closed (reader gone) or a non-DATA message: nothing left
                // to deliver to. The lane is being torn down.
                Err(_) => return false,
            }
            self.expect = self.expect.wrapping_add(1);
            self.since_ack = self.since_ack.wrapping_add(1);
        }
    }
}

/// A sender's unacked DATA, shared with the receiver of this stream's ACKs
/// (`dispatch`). Go-Back-N: `base` is the oldest unacked seq, `queue` holds
/// exactly `write_seq - base` frames in send order, and `last_progress` is
/// when an ACK last moved `base` (the retransmit timer restarts from it).
pub(crate) struct SendState {
    pub(crate) base: u32,
    pub(crate) queue: VecDeque<Bytes>,
    pub(crate) last_progress: std::time::Instant,
    /// Wakes the writer: an ACK freed window space, or the retransmit
    /// timer fired. Registered by `poll_write`/`poll_shutdown` on return.
    waker: Option<std::task::Waker>,
}

/// One ACK frame: the next in-order seq this side expects on `id`, plus
/// the direction it confirms. One stream carries both directions' DATA
/// (SOCKS request + response), each with its own seq space on the same
/// id — so an ACK must say WHICH seq space it confirms, or an echo peer's
/// ACK of received DATA would be misread as advancing the ACKer's own
/// send window. `dir` is always [`ACK_DIR_DATA`]: this ACK confirms the
/// DATA frames the PEER sent on this id (the ACK generator is their
/// receiver). The peer applies it to its send window for this id.
pub(crate) fn ack_frame(id: u32, cum: u32) -> Vec<u8> {
    let mut f = Vec::with_capacity(10);
    f.push(ACK);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&cum.to_be_bytes());
    f.push(ACK_DIR_DATA);
    f
}

/// ACK `dir` value: confirms the DATA frames the peer sent on this id
/// (the generator received them). There is no other direction: an ACK is
/// always generated by the receiver of DATA.
pub(crate) const ACK_DIR_DATA: u8 = 1;

/// Demultiplexing table shared by one hop.
pub struct StreamTable {
    inner: Mutex<TableInner>,
    /// Next locally allocated stream id (see [`StreamSide`] for the
    /// odd/even invariant). Stepped +2 from its start.
    next_id: AtomicU32,
    dgrams: tokio::sync::broadcast::Sender<(Vec<u8>, SocketAddr)>,
    /// Congestion sink (#12 observability hook): set once at hop bring-up.
    /// `Mutex` (never held across await) guards the one-time install;
    /// counters are atomics so hot paths never lock for accounting.
    sink: Mutex<Option<(String, tokio::sync::broadcast::Sender<HopEvent>)>>,
    /// Cumulative stream-lane drops (bounded lane overflow, FIN loss).
    stream_drops: AtomicU64,
    /// Cumulative datagram-lag skips (`Lagged` on the dgram fan-out).
    dgram_drops: AtomicU64,
    /// Remote OPENs rejected for naming a locally-allocated id (finding 3
    /// fail-closed accounting).
    rejected_opens: AtomicU64,
    /// Cumulative in-order chunks held back by a slow reader (delivered
    /// later, never lost).
    stream_deferrals: AtomicU64,
}

struct TableInner {
    streams: HashMap<u32, StreamEntry>,
}

impl StreamTable {
    /// Table dialing from `side`'s id space. The hop installs
    /// [`StreamSide::Initiator`] (it always initiates the WireGuard
    /// handshake); test responders install `Responder`.
    pub fn new_with_side(side: StreamSide) -> Self {
        let first = match side {
            StreamSide::Initiator => 1,
            StreamSide::Responder => 2,
        };
        let table = StreamTable::new();
        table.next_id.store(first, Ordering::Relaxed);
        table
    }

    pub fn new() -> Self {
        let (dgrams, _) = tokio::sync::broadcast::channel(256);
        StreamTable {
            inner: Mutex::new(TableInner {
                streams: HashMap::new(),
            }),
            next_id: AtomicU32::new(1),
            dgrams,
            sink: Mutex::new(None),
            stream_drops: AtomicU64::new(0),
            dgram_drops: AtomicU64::new(0),
            rejected_opens: AtomicU64::new(0),
            stream_deferrals: AtomicU64::new(0),
        }
    }

    pub fn subscribe_dgrams(&self) -> tokio::sync::broadcast::Receiver<(Vec<u8>, SocketAddr)> {
        self.dgrams.subscribe()
    }

    /// Install the congestion sink once (hop bring-up). Later calls replace
    /// it; `None` (tests, table-only use) means count without emitting.
    pub fn observe(&self, hop_id: String, events: tokio::sync::broadcast::Sender<HopEvent>) {
        *self.sink.lock().unwrap() = Some((hop_id, events));
    }

    /// Start the receiver's periodic ACK task (hop bring-up). Every
    /// [`ACK_INTERVAL`] it repeats the current ACK for each lane whose
    /// position the peer may not know yet — frames delivered since its
    /// last ACK, or a gap (buffered out-of-order frames) the sender must
    /// refill. This is what makes a lost ACK recoverable: without it one
    /// dropped ACK frame would park the peer's window until its own
    /// retransmit timer, every time. Returns the abort handle (hop stop).
    pub fn start_acks(self: &Arc<Self>, send: SendFrame) -> tokio::task::AbortHandle {
        let table = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(ACK_INTERVAL).await;
                let Some(table) = table.upgrade() else {
                    break;
                };
                for frame in table.pending_acks() {
                    // A full egress queue is not an error: the next tick
                    // repeats the ACK.
                    let _ = send.try_send_frame(frame);
                }
            }
        })
        .abort_handle()
    }

    /// One ACK per lane with an unreported position (see [`Self::start_acks`]).
    fn pending_acks(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut t = self.inner.lock().unwrap();
        for (id, entry) in t.streams.iter_mut() {
            if entry.since_ack > 0 || !entry.pending.is_empty() {
                out.push(ack_frame(*id, entry.expect));
                entry.since_ack = 0;
            }
        }
        out
    }

    /// Attach a live lane plus a send window for `id` (test peer: an echo
    /// server that both receives and replies on one stream). Returns the
    /// window, the lane's receiver, and the next echo seq.
    ///
    /// A lane created by `dispatch`'s OPEN arm drops its receiver (inbound
    /// streams are write-only locally), which would make `advance` see
    /// `Closed` and never move the cursor — the peer's send window would
    /// then stall at [`SEND_WINDOW`] frames forever. This helper keeps the
    /// receiver so the peer can actually drain the lane.
    pub(crate) fn attach_lane(
        &self,
        id: u32,
    ) -> (
        Arc<Mutex<SendState>>,
        tokio::sync::mpsc::Receiver<StreamMsg>,
    ) {
        let state = Arc::new(Mutex::new(SendState {
            base: 0,
            queue: VecDeque::new(),
            last_progress: Instant::now(),
            waker: None,
        }));
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_QUEUE_CAP);
        let mut t = self.inner.lock().unwrap();
        // Replace any lane `dispatch`'s OPEN arm already created: that one
        // dropped its receiver (write-only inbound), and keeping it would
        // leave `advance` seeing `Closed` and the peer's window stalled.
        t.streams.insert(
            id,
            StreamEntry {
                tx,
                expect: 0,
                pending: BTreeMap::new(),
                held: None,
                since_ack: 0,
                send: Some(state.clone()),
            },
        );
        (state, rx)
    }

    /// Cumulative stream-lane drops since creation.
    pub fn stream_drops(&self) -> u64 {
        self.stream_drops.load(Ordering::Relaxed)
    }

    /// Cumulative datagram-lag skips since creation.
    pub fn dgram_drops(&self) -> u64 {
        self.dgram_drops.load(Ordering::Relaxed)
    }

    /// Remote OPENs rejected for naming a locally-allocated (peer-space)
    /// stream id since creation (finding 3 accounting).
    pub fn rejected_opens(&self) -> u64 {
        self.rejected_opens.load(Ordering::Relaxed)
    }

    /// Cumulative in-order chunks held back by a slow reader since creation
    /// (delivered later, never lost — so they are not in `stream_drops`).
    pub fn stream_deferrals(&self) -> u64 {
        self.stream_deferrals.load(Ordering::Relaxed)
    }

    /// The reader of `id` took a chunk, freeing a lane slot: release the
    /// chunk `dispatch` held when the lane was full. Synchronous; the table
    /// lock is held only for the queue step (never across an await).
    fn resume_held(&self, id: u32) {
        if let Some(entry) = self.inner.lock().unwrap().streams.get_mut(&id) {
            entry.advance();
        }
    }

    /// The locally allocated id space: odd for the handshake initiator,
    /// even for the responder (see [`StreamSide`]).
    fn allocates_parity(&self) -> u32 {
        self.next_id.load(Ordering::Relaxed) & 1
    }

    /// Drop every stream entry (hop stop): closing the per-lane channels
    /// delivers EOF/error to parked readers — writes already fail `Closed`.
    pub fn clear(&self) {
        self.inner.lock().unwrap().streams.clear();
    }

    /// Count stream-lane drops and emit one `Congested` carrying the new
    /// cumulative total (best-effort: a full event bus drops the event, and
    /// the session forwarder's own lag accounting re-emits the count).
    pub fn record_stream_drops(&self, n: u64) {
        if n == 0 {
            return;
        }
        let total = self.stream_drops.fetch_add(n, Ordering::Relaxed) + n;
        self.emit_congested(total);
    }

    /// Count datagram-lag skips (same emit rule as stream drops).
    pub fn record_dgram_drops(&self, n: u64) {
        if n == 0 {
            return;
        }
        let total = self.dgram_drops.fetch_add(n, Ordering::Relaxed) + n;
        self.emit_congested(total);
    }

    fn emit_congested(&self, dropped: u64) {
        let sink = self.sink.lock().unwrap();
        if let Some((hop_id, events)) = sink.as_ref() {
            let _ = events.send(HopEvent::Congested {
                hop_id: hop_id.clone(),
                dropped,
            });
        }
    }
}

impl Default for StreamTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Route one decrypted frame. Unknown/stale frames are ignored, never fatal.
///
/// Takes the frame buffer by value: `Bytes::from` reuses the caller's
/// allocation (the pump's copy out of its reused decrypt buffer is the one
/// and only copy on ingress) and `slice` drops the 9-byte DATA header by
/// refcount — the pre-`Bytes` code copied the payload a second time here.
///
/// The pump uses [`dispatch_with_acks`], which also returns the ACK frames
/// this frame makes due; this entry point drops them (fine wherever no
/// peer is waiting on ACKs: unit tests, one-way use).
pub fn dispatch(table: &StreamTable, frame: Vec<u8>) -> Result<(), String> {
    dispatch_with_acks(table, frame).map(|_| ())
}

/// [`dispatch`], returning the channel frames (ACKs) the caller must send
/// back in response, in order.
pub fn dispatch_with_acks(table: &StreamTable, frame: Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    if frame.is_empty() {
        return Ok(Vec::new());
    }
    match frame[0] {
        OPEN => {
            let (id, _dst) = parse_open(&frame[1..])?;
            // Parity invariant (finding 3): remote OPENs must name the
            // peer's id space — the complement of ours (odd initiator ⇄
            // even responder). An OPEN in OUR space would collide with a
            // locally allocated stream: pre-fix it was silently ignored
            // while later DATA cross-wired that local lane. Fail closed:
            // reject (never insert over a local lane) and count.
            if id & 1 == table.allocates_parity() {
                table.rejected_opens.fetch_add(1, Ordering::Relaxed);
                return Ok(Vec::new());
            }
            let mut t = table.inner.lock().unwrap();
            if !t.streams.contains_key(&id) {
                if t.streams.len() >= MAX_STREAMS {
                    // Table full: drop the OPEN and count it (bounded,
                    // observable) instead of growing without bound.
                    drop(t);
                    table.record_stream_drops(1);
                    return Ok(Vec::new());
                }
                let (tx, _) = tokio::sync::mpsc::channel(STREAM_QUEUE_CAP);
                t.streams.insert(
                    id,
                    StreamEntry {
                        tx,
                        expect: 0,
                        pending: BTreeMap::new(),
                        held: None,
                        since_ack: 0,
                        send: None,
                    },
                );
            }
            Ok(Vec::new())
        }
        DATA => {
            if frame.len() < 9 {
                return Ok(Vec::new());
            }
            // Guarded by the `frame.len() < 9` early return above.
            let id = u32::from_be_bytes(frame[1..5].try_into().expect("DATA header is 8 bytes"));
            let seq = u32::from_be_bytes(frame[5..9].try_into().expect("DATA header is 8 bytes"));
            // Zero-copy handoff: no payload copy, header sliced by refcount.
            let payload = Bytes::from(frame).slice(9..);
            // Bounded lane: the queue step cannot block (sync path, table
            // lock held). A full lane must not grow — but on the IN-ORDER
            // seq it is a slow reader, not a loss: the chunk is held (one
            // slot) and delivered by the reader's next take. Per the module
            // contract (loss stalls a stream, never silent corruption) the
            // in-order cursor is NOT advanced until the chunk is actually
            // queued: advancing first would let seq N+1 take the slot N was
            // held for, punching a hole the reader sees as corruption. A
            // closed lane (reader gone) drops silently.
            let mut dropped = 0u64;
            let mut ack: Option<Vec<u8>> = None;
            let held_back = {
                let mut t = table.inner.lock().unwrap();
                let Some(entry) = t.streams.get_mut(&id) else {
                    return Ok(Vec::new());
                };
                let ahead = seq.wrapping_sub(entry.expect);
                let behind = entry.expect.wrapping_sub(seq);
                if ahead == 0 {
                    // In-order: deliver it and whatever it unblocks.
                    // A held chunk owns the in-order slot and the cursor
                    // has not moved: this is a retransmission. Nothing to
                    // do until the reader drains.
                    let held_back = if entry.held.is_none() {
                        entry.held = Some(payload);
                        entry.advance()
                    } else {
                        false
                    };
                    // ACK when caught up (nothing buffered ahead, nothing
                    // held): the sender's whole window may now be ackable,
                    // and a stream that sends fewer than ACK_EVERY frames
                    // and goes quiet — a one-frame request — must still be
                    // confirmed, or its sender resends forever. Mid-stream,
                    // the counter paces ACKs instead.
                    let caught_up = entry.pending.is_empty() && entry.held.is_none();
                    if caught_up || entry.since_ack >= ACK_EVERY {
                        ack = Some(ack_frame(id, entry.expect));
                        entry.since_ack = 0;
                    }
                    held_back
                } else if ahead < REORDER_WINDOW {
                    // Ahead of the cursor: its predecessor was lost. Buffer
                    // it (a conforming sender's window is smaller than this
                    // one, so it always fits) and repeat the ACK so the
                    // sender resends now instead of on its full timer.
                    entry.pending.entry(seq).or_insert(payload);
                    ack = Some(ack_frame(id, entry.expect));
                    false
                } else if behind < REORDER_WINDOW {
                    // Recently delivered: a duplicate from a Go-Back-N
                    // resend. Always confirm the position, never pace it:
                    // the duplicate is proof the sender never saw the ACK
                    // for data already delivered, and nothing else on this
                    // receiver will ever say so (its pacing counter is
                    // reset and nothing is buffered). Unanswered, the
                    // sender resends forever and `flush` never returns.
                    ack = Some(ack_frame(id, entry.expect));
                    false
                } else {
                    // Farther than the reorder window in either direction,
                    // which no conforming sender produces (its window is
                    // smaller). Count it (surfaced as `Congested`) — never
                    // buffer it.
                    dropped += 1;
                    false
                }
            };
            if held_back {
                table.stream_deferrals.fetch_add(1, Ordering::Relaxed);
            }
            table.record_stream_drops(dropped);
            Ok(ack.into_iter().collect())
        }
        ACK => {
            // `[ACK][id u32][cum u32][dir u8]`; `dir` must name the DATA
            // direction (see `ack_frame`). Anything else is dropped, never
            // guessed: a misapplied ACK would silently free the wrong
            // window slot.
            if frame.len() < 10 || frame[9] != ACK_DIR_DATA {
                return Ok(Vec::new());
            }
            // Guarded by the `frame.len() < 10` early return above.
            let id = u32::from_be_bytes(frame[1..5].try_into().expect("ACK header is 8 bytes"));
            let cum = u32::from_be_bytes(frame[5..9].try_into().expect("ACK header is 8 bytes"));
            let t = table.inner.lock().unwrap();
            let Some(entry) = t.streams.get(&id) else {
                return Ok(Vec::new());
            };
            let Some(send) = entry.send.clone() else {
                return Ok(Vec::new());
            };
            drop(t);
            // `SendState` has its own lock (never held with the table lock:
            // `dispatch` reads it only to clone the Arc, then releases).
            let mut s = send.lock().unwrap();
            let advanced = cum.wrapping_sub(s.base);
            if advanced == 0 || advanced as usize > s.queue.len() {
                return Ok(Vec::new()); // duplicate, stale, or impossible
            }
            for _ in 0..advanced {
                s.queue.pop_front();
            }
            s.base = cum;
            s.last_progress = std::time::Instant::now();
            if let Some(waker) = s.waker.take() {
                waker.wake();
            }
            Ok(Vec::new())
        }
        FIN => {
            if frame.len() < 5 {
                return Ok(Vec::new());
            }
            // Guarded by the `frame.len() < 5` early return above.
            let id = u32::from_be_bytes(frame[1..5].try_into().expect("FIN header is 4 bytes"));
            let mut t = table.inner.lock().unwrap();
            if let Some(entry) = t.streams.remove(&id) {
                // Best-effort: on a full lane the FIN is skipped, but the
                // entry (and its sender) is still removed above, so the
                // reader observes EOF via channel close either way.
                let _ = entry.tx.try_send(StreamMsg::Fin);
            }
            Ok(Vec::new())
        }
        DGRAM => {
            let (dst, payload) = parse_dgram(&frame[1..])?;
            let _ = table.dgrams.send((payload, dst));
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

/// Build one DATA frame (responder echo path and tests).
pub(crate) fn data_frame_for(id: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    f.push(DATA);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Parse a `[len u8][dst "ip:port" utf8]` tail shared by OPEN and DGRAM.
/// Returns the destination and the total bytes consumed (1 + len).
fn parse_dst(b: &[u8]) -> Result<(SocketAddr, usize), String> {
    if b.is_empty() {
        return Err("short dst".into());
    }
    let len = b[0] as usize;
    if b.len() < 1 + len {
        return Err("short dst".into());
    }
    let dst: SocketAddr = std::str::from_utf8(&b[1..1 + len])
        .map_err(|e| e.to_string())?
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    Ok((dst, 1 + len))
}

fn parse_open(mut b: &[u8]) -> Result<(u32, SocketAddr), String> {
    if b.len() < 5 {
        return Err("short OPEN".into());
    }
    // Guarded by the `b.len() < 5` check above: at least 4 id bytes.
    let id = u32::from_be_bytes(b[..4].try_into().expect("OPEN id is 4 bytes"));
    b = &b[4..];
    let (dst, _) = parse_dst(b)?;
    Ok((id, dst))
}

fn parse_dgram(b: &[u8]) -> Result<(SocketAddr, Vec<u8>), String> {
    let (dst, used) = parse_dst(b)?;
    Ok((dst, b[used..].to_vec()))
}

/// Open an outbound stream to `dst`. Sends OPEN, returns the stream handle.
///
/// The id is allocated from this table's parity space (see [`StreamSide`]):
/// odd when we initiated the WireGuard handshake, even when we answered.
/// The remote end allocates the complementary space, so `dispatch` can
/// reject any inbound OPEN that names our space (finding 3: pre-fix both
/// ends drew from one counter and a peer OPEN could collide with a local
/// stream, silently cross-wiring the lane).
pub async fn open_stream(
    table: &Arc<StreamTable>,
    dst: SocketAddr,
    send: SendFrame,
) -> Result<WgTcpStream, String> {
    // Same bound as inbound OPENs: an unbounded outbound burst is the
    // same memory hole through the local API. Decided BEFORE anything
    // goes on the wire: an OPEN already sent makes the peer open a lane
    // for an id that then gets no stream and no FIN, a dead lane in the
    // peer's table until its own cap silently drops OPENs.
    if table.inner.lock().unwrap().streams.len() >= MAX_STREAMS {
        return Err("too many concurrent streams".to_string());
    }
    let id = fresh_id(table);
    let dst_s = dst.to_string();
    let mut frame = Vec::with_capacity(5 + 1 + dst_s.len());
    frame.push(OPEN);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(dst_s.len() as u8);
    frame.extend_from_slice(dst_s.as_bytes());
    send.send_frame(frame).await.map_err(|e| e.to_string())?;
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_QUEUE_CAP);
    let state = Arc::new(Mutex::new(SendState {
        base: 0,
        queue: VecDeque::new(),
        last_progress: std::time::Instant::now(),
        waker: None,
    }));
    let progress = Arc::new(tokio::sync::Notify::new());
    {
        let mut t = table.inner.lock().unwrap();
        t.streams.insert(
            id,
            StreamEntry {
                tx,
                expect: 0,
                pending: BTreeMap::new(),
                held: None,
                since_ack: 0,
                send: Some(state.clone()),
            },
        );
    }
    // Retransmit timer. Holds only a Weak to the stream's liveness token, so
    // it ends on its own when the stream drops (no detached task per
    // closed stream): the stream's Drop notifies `progress`, and the
    // liveness check runs before each park so a drop that lands between
    // the window draining and the park is still observed. It sleeps until
    // `progress` is notified (a write made the window non-empty) or the
    // retransmit deadline passes — an idle stream costs no wakeups at all.
    let alive = Arc::new(());
    {
        let alive = Arc::downgrade(&alive);
        let state = state.clone();
        let progress = progress.clone();
        let send = send.clone();
        tokio::spawn(async move {
            loop {
                if alive.upgrade().is_none() {
                    return;
                }
                progress.notified().await;
                // Track this window until it drains.
                loop {
                    let Some(_keep) = alive.upgrade() else {
                        return;
                    };
                    let wait = {
                        let s = state.lock().unwrap();
                        if s.queue.is_empty() {
                            None
                        } else {
                            Some(RETRANSMIT_TIMEOUT.saturating_sub(s.last_progress.elapsed()))
                        }
                    };
                    let Some(wait) = wait else {
                        break; // window drained: sleep until the next write
                    };
                    tokio::time::sleep(wait.max(RETRANSMIT_TICK)).await;
                    let due = {
                        let s = state.lock().unwrap();
                        !s.queue.is_empty() && s.last_progress.elapsed() >= RETRANSMIT_TIMEOUT
                    };
                    if due {
                        // Snapshot under the lock, resend OUTSIDE it: the
                        // send chain returns through the peer's ACK and
                        // re-locks this state — holding the lock across the
                        // send would deadlock against our own recovery.
                        let (base, chunks) = {
                            let s = state.lock().unwrap();
                            (s.base, s.queue.iter().cloned().collect::<Vec<_>>())
                        };
                        resend_window(&base, &chunks, id, &send);
                        // Let a parked flush/shutdown re-evaluate: the
                        // window may now be unrecoverable (peer gone), and
                        // its caller must not hang on a wake that never
                        // comes.
                        let mut s = state.lock().unwrap();
                        if let Some(waker) = s.waker.take() {
                            waker.wake();
                        }
                    }
                }
            }
        });
    }
    Ok(WgTcpStream {
        id,
        table: table.clone(),
        rx,
        send,
        state,
        progress,
        // Dropped with the stream: the retransmit timer's Weak expires.
        _alive: alive,
        read_buf: VecDeque::new(),
        eof: false,
        write_seq: AtomicU32::new(0),
    })
}

/// How often each sender checks its retransmit deadline. The timer
/// sleeps the remaining time to the deadline, so this only bounds how much
/// earlier than the deadline it may re-check after a partial wait.
pub(crate) const RETRANSMIT_TICK: std::time::Duration = std::time::Duration::from_millis(5);

/// Go-Back-N: resend the whole unacked window in seq order, from a
/// snapshot taken under the window lock. The lock MUST NOT be held across
/// the send: the resend's ACK returns through the link into this very
/// window's lock, and holding it would deadlock the recovery.
fn resend_window(base: &u32, chunks: &[Bytes], id: u32, send: &SendFrame) {
    for (i, chunk) in chunks.iter().enumerate() {
        let seq = base.wrapping_add(i as u32);
        let mut frame = Vec::with_capacity(9 + chunk.len());
        frame.push(DATA);
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(chunk);
        if send.try_send_frame(frame).is_err() {
            break;
        }
    }
}

fn fresh_id(table: &StreamTable) -> u32 {
    // Parity-stepped allocator (see [`StreamSide`]): odd for the initiator,
    // even for the responder. Uniqueness needs atomicity, not cross-thread
    // ordering; `fetch_add(2)` keeps every id in the same space (u32 wrap
    // preserves parity: …, 4294967295, 1, … odd / …, 4294967294, 0, … even).
    table.next_id.fetch_add(2, Ordering::Relaxed)
}

/// Encode one UDP datagram for `dst`.
pub fn encode_dgram(dst: &SocketAddr, payload: &[u8]) -> Vec<u8> {
    encode_dgram_prefixed(&dgram_prefix(dst), payload)
}

/// Pre-encode the `[DGRAM][len u8][dst]` header for a destination-bound
/// flow (encoded once per flow, not formatted per datagram — same reason
/// as the masque prefix).
pub fn dgram_prefix(dst: &SocketAddr) -> Vec<u8> {
    let dst_s = dst.to_string();
    let mut prefix = Vec::with_capacity(2 + dst_s.len());
    prefix.push(DGRAM);
    prefix.push(dst_s.len() as u8);
    prefix.extend_from_slice(dst_s.as_bytes());
    prefix
}

/// Append a payload to a pre-encoded [`dgram_prefix`].
pub fn encode_dgram_prefixed(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(prefix.len() + payload.len());
    frame.extend_from_slice(prefix);
    frame.extend_from_slice(payload);
    frame
}

/// Max bytes accepted per `poll_write` call (one DATA frame).
/// Sized for throughput, not for path MTU — measured 146 MiB/s vs 49 MiB/s
/// for 1400 B segments (loopback, 8K turns, release, i5-12400). The tradeoff is
/// explicit: an 8.2K outer datagram fragments on 1500-MTU paths (six
/// fragments; one lost fragment kills the datagram on a path documented as
/// stall-on-loss) and costs ~8 MB worst-case egress queue memory per hop at
/// full queue. 1400 B would stay unfragmented but costs 3x per-byte overhead
/// (6x boringtun encrypts, syscalls, queue ops). Revisit alongside
/// loss-aware reliability work; until then throughput wins and the lamp is
/// documented here, not hidden.
pub const WRITE_SEGMENT: usize = 8192;

/// A TCP-like byte stream over the tunnel channel.
pub struct WgTcpStream {
    id: u32,
    table: Arc<StreamTable>,
    rx: tokio::sync::mpsc::Receiver<StreamMsg>,
    send: SendFrame,
    /// This stream's unacked window, shared with the ACK arm of
    /// [`dispatch_with_acks`] (which advances it and wakes the writer).
    state: Arc<Mutex<SendState>>,
    /// Wakes the retransmit timer when a write makes the window non-empty
    /// (an idle stream's timer sleeps and costs nothing).
    progress: Arc<tokio::sync::Notify>,
    /// Liveness token for the retransmit timer: it holds a Weak and exits
    /// when this drops with the stream.
    _alive: Arc<()>,
    /// Reassembly chunks in arrival order. `Bytes` chunks (not flat bytes):
    /// draining copies whole slices, never byte-by-byte.
    read_buf: VecDeque<Bytes>,
    eof: bool,
    write_seq: AtomicU32,
}

fn fin_frame(id: u32) -> Vec<u8> {
    let mut frame = vec![0u8; 5];
    frame[0] = FIN;
    frame[1..5].copy_from_slice(&id.to_be_bytes());
    frame
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        // Best-effort FIN: under congestion the entry removal below still
        // delivers EOF via channel close. A congested FIN counts — it is a
        // real congestion loss, surfaced as `Congested`.
        match self.send.try_send_frame(fin_frame(self.id)) {
            Ok(()) => {}
            Err(e) if e.is_backpressure() => self.table.record_stream_drops(1),
            Err(_) => {}
        }
        self.table.inner.lock().unwrap().streams.remove(&self.id);
        // Wake the retransmit timer so it observes the liveness token
        // dropping: it parks here while its window is empty, which is
        // every stream's idle state, and would otherwise never exit.
        self.progress.notify_one();
    }
}

impl tokio::io::AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            // Drain buffered chunks slice-wise: each chunk crosses into the
            // caller's buffer with one `put_slice`, not one `pop_front` per
            // byte (the old loop cost a call per byte — ~32M iterations for
            // a 32 MiB transfer).
            while buf.remaining() > 0 {
                let Some(front) = this.read_buf.front_mut() else {
                    break;
                };
                let n = front.len().min(buf.remaining());
                buf.put_slice(&front.split_to(n));
                if this.read_buf[0].is_empty() {
                    this.read_buf.pop_front();
                }
            }
            if !buf.filled().is_empty() {
                return std::task::Poll::Ready(Ok(()));
            }
            if this.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                std::task::Poll::Ready(Some(StreamMsg::Data(data))) => {
                    if !data.is_empty() {
                        this.read_buf.push_back(data);
                    }
                    // This take freed a lane slot: release the chunk
                    // `dispatch` held when the lane was full.
                    this.table.resume_held(this.id);
                }
                std::task::Poll::Ready(Some(StreamMsg::Fin)) | std::task::Poll::Ready(None) => {
                    this.eof = true;
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Cap segment size so the outer datagram stays unfragmented
        // (see WRITE_SEGMENT).
        let n = buf.len().min(WRITE_SEGMENT);
        let this = self.get_mut();
        // Flow control: the unacked window is full. This is what keeps a
        // fast writer from overrunning the peer's receive buffer — the
        // loss that stalled every streaming transfer before ACKs existed.
        // Park until an ACK (or a retransmit tick) frees space.
        {
            let mut s = this.state.lock().unwrap();
            if s.queue.len() >= SEND_WINDOW {
                s.waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
        }
        // The seq is committed ONLY on an accepted frame (finding 2): the
        // pre-fix code consumed a seq via `fetch_add` before `try_send_frame`
        // and, on egress backpressure, dropped the frame while keeping the
        // seq — a permanent hole the receiver's in-order cursor parked on
        // forever. A backpressured write parks its waker and retries the
        // SAME seq, so acceptance order equals seq order and the receiver
        // never sees a gap (the retried frame is byte-identical: id, seq,
        // payload). The window records the frame BEFORE the send: an ACK
        // generated inside the send chain must find the frame accounted
        // for, or `advanced > queue.len()` would reject it as impossible.
        let seq = this.write_seq.load(Ordering::Relaxed);
        let mut s = this.state.lock().unwrap();
        s.queue.push_back(Bytes::copy_from_slice(&buf[..n]));
        if s.queue.len() == 1 {
            s.last_progress = std::time::Instant::now();
            // Window just became non-empty: start the retransmit timer (it
            // sleeps while nothing is unacked).
            drop(s);
            this.progress.notify_one();
        } else {
            drop(s);
        }
        let mut frame = Vec::with_capacity(9 + n);
        frame.push(DATA);
        frame.extend_from_slice(&this.id.to_be_bytes());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&buf[..n]);
        match this.send.try_send_frame(frame) {
            Ok(()) => {
                // Commit: this seq is now in flight and unacked.
                this.write_seq.store(seq.wrapping_add(1), Ordering::Relaxed);
                std::task::Poll::Ready(Ok(n))
            }
            Err(e) if e.is_backpressure() => {
                // Egress-queue full (distinct from the window): the seq is
                // uncommitted and the record comes back — the retry reuses
                // this exact push. Park on queue space — exactly one
                // waiter per `Pending`, woken when `reserve` succeeds.
                this.state.lock().unwrap().queue.pop_back();
                let waker = cx.waker().clone();
                let waiter = this.send.congestion_waiter();
                tokio::spawn(async move {
                    waiter.await;
                    waker.wake();
                });
                std::task::Poll::Pending
            }
            Err(e) => {
                // Terminal: the frame never entered the egress queue and
                // will never be ACKed — take the record back so the window
                // is truthful.
                this.state.lock().unwrap().queue.pop_back();
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    e.to_string(),
                )))
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // On a reliable stream "flushed" means the peer has it: wait for
        // the unacked window to drain.
        self.get_mut().await_window_drained(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // FIN must not overtake unacked DATA: the receiver tears its lane
        // down on FIN and would drop a later retransmission.
        std::task::ready!(this.await_window_drained(cx))?;
        match this.send.try_send_frame(fin_frame(this.id)) {
            Ok(()) => std::task::Poll::Ready(Ok(())),
            Err(e) if e.is_backpressure() => {
                let waker = cx.waker().clone();
                let waiter = this.send.congestion_waiter();
                tokio::spawn(async move {
                    waiter.await;
                    waker.wake();
                });
                std::task::Poll::Pending
            }
            Err(e) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
        }
    }
}

impl WgTcpStream {
    /// `Ready` once every DATA this stream sent has been ACKed; otherwise
    /// parks the caller's waker on the window (an ACK wakes it).
    fn await_window_drained(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut s = self.state.lock().unwrap();
        if s.queue.is_empty() {
            return std::task::Poll::Ready(Ok(()));
        }
        s.waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

impl ByteStream for WgTcpStream {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct StubSender;

    #[async_trait::async_trait]
    impl FrameSender for StubSender {
        async fn send_frame(&self, _frame: Vec<u8>) -> Result<(), HopError> {
            Ok(())
        }
        fn try_send_frame(&self, _frame: Vec<u8>) -> Result<(), HopError> {
            Ok(())
        }
        fn congestion_waiter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    fn data_frame(id: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(9 + payload.len());
        f.push(DATA);
        f.extend_from_slice(&id.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// One direction of an in-memory link between two peers' stream tables:
    /// hands frames to the far side's `dispatch_with_acks` and routes the
    /// ACKs that produces back through `back` (the reverse link). Same
    /// shape as the pump, minus the tunnel. `drop_data` lists DATA seqs the
    /// carrier loses; `hold_acks` keeps every ACK queued until released
    /// (a window-bound test drives ACKs itself).
    struct Link {
        peer: Mutex<Arc<StreamTable>>,
        back: Mutex<Option<Arc<Link>>>,
        drop_data: Mutex<std::collections::HashSet<u32>>,
        hold_acks: AtomicBool,
        held_acks: Mutex<Vec<Vec<u8>>>,
        sent: Mutex<Vec<(u8, u32)>>,
        /// ACKs still to lose on this link (a lossy reverse path).
        drop_acks: AtomicU64,
    }

    impl Link {
        /// Two links joined into a bidirectional pair: `a` delivers to
        /// `b`'s table, `b` delivers to `a`'s.
        fn pair(a: Arc<StreamTable>, b: Arc<StreamTable>) -> (Arc<Link>, Arc<Link>) {
            let a_side = Arc::new(Link {
                peer: Mutex::new(b),
                back: Mutex::new(None),
                drop_data: Mutex::new(std::collections::HashSet::new()),
                hold_acks: AtomicBool::new(false),
                held_acks: Mutex::new(Vec::new()),
                sent: Mutex::new(Vec::new()),
                drop_acks: AtomicU64::new(0),
            });
            let b_side = Arc::new(Link {
                peer: Mutex::new(a),
                back: Mutex::new(Some(a_side.clone())),
                drop_data: Mutex::new(std::collections::HashSet::new()),
                hold_acks: AtomicBool::new(false),
                held_acks: Mutex::new(Vec::new()),
                sent: Mutex::new(Vec::new()),
                drop_acks: AtomicU64::new(0),
            });
            *a_side.back.lock().unwrap() = Some(b_side.clone());
            (a_side, b_side)
        }
    }

    #[async_trait::async_trait]
    impl FrameSender for Link {
        async fn send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            self.try_send_frame(frame)
        }
        fn try_send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            let (kind, seq) = (
                frame[0],
                if frame.len() >= 9 {
                    u32::from_be_bytes(frame[5..9].try_into().expect("header"))
                } else {
                    0
                },
            );
            self.sent.lock().unwrap().push((kind, seq));
            if kind == ACK
                && self
                    .drop_acks
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    .is_ok()
            {
                return Ok(()); // the carrier loses this ACK
            }
            if kind == DATA && self.drop_data.lock().unwrap().remove(&seq) {
                return Ok(()); // the carrier loses this frame
            }
            let peer = self.peer.lock().unwrap().clone();
            let acks = dispatch_with_acks(&peer, frame).expect("peer dispatches");
            let back = self.back.lock().unwrap().clone();
            for ack in acks {
                if let Some(back) = &back {
                    if self.hold_acks.load(Ordering::Relaxed) {
                        self.held_acks.lock().unwrap().push(ack);
                    } else {
                        let _ = back.try_send_frame(ack);
                    }
                }
            }
            Ok(())
        }
        fn congestion_waiter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    /// The receiving end of an inbound lane, as the production reader would
    /// hold it. `open` inserts a lane for a PEER-allocated id (even, for a
    /// responder-side table) and returns its receive handle.
    fn open_inbound(table: &StreamTable, id: u32) -> tokio::sync::mpsc::Receiver<StreamMsg> {
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_QUEUE_CAP);
        table.inner.lock().unwrap().streams.insert(
            id,
            StreamEntry {
                tx,
                expect: 0,
                pending: BTreeMap::new(),
                held: None,
                since_ack: 0,
                send: None,
            },
        );
        rx
    }

    /// Dropping a stream must end its retransmit timer. The timer parks on
    /// `progress.notified()` whenever its window is empty — the idle state
    /// of every stream — and only checks its liveness `Weak` after a wake,
    /// so a drop that never notifies strands the task. It holds a strong
    /// `SendFrame`, which is the hop's egress: one leaked task per closed
    /// connection, each pinning the hop.
    #[tokio::test]
    async fn dropping_a_stream_ends_its_retransmit_timer() {
        let sender = Arc::new(StreamTable::new());
        let receiver = Arc::new(StreamTable::new_with_side(StreamSide::Responder));
        let (to_peer, _from_peer) = Link::pair(sender.clone(), receiver.clone());
        let send: SendFrame = to_peer.clone();
        let stream = open_stream(&sender, "127.0.0.1:1".parse().unwrap(), send.clone())
            .await
            .expect("opens");
        drop(send);
        // `Link::pair` joins its two links with `back` pointers into a
        // cycle, so `to_peer` never drops here; that is the harness, not
        // the leak. The leak signal is the strong ref the timer task adds
        // on top of the test's own binding, the cycle's `back` pointer and
        // the live stream's sender: it must go once the stream is gone.
        let baseline = 2;
        assert_eq!(
            Arc::strong_count(&to_peer),
            baseline + 2,
            "the live stream and its timer task each hold the egress sender"
        );
        drop(stream);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&to_peer) > baseline && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            Arc::strong_count(&to_peer),
            baseline,
            "the timer task must exit with its stream and release the egress sender"
        );
    }

    /// A lost trailing ACK must not park the sender's window. After the
    /// last in-order frame the receiver has reported everything
    /// (`since_ack == 0`, nothing buffered), so neither its pacing counter
    /// nor the periodic repeat has anything to say; only the sender's
    /// retransmissions arrive. Each is a duplicate (`behind` the cursor),
    /// and a duplicate must always be answered — otherwise the sender
    /// resends forever and `flush`/`shutdown` never return.
    #[tokio::test]
    async fn lost_trailing_ack_does_not_park_the_send_window() {
        let sender = Arc::new(StreamTable::new());
        let receiver = Arc::new(StreamTable::new_with_side(StreamSide::Responder));
        let (to_peer, from_peer) = Link::pair(sender.clone(), receiver.clone());
        use tokio::io::AsyncWriteExt;
        let mut stream = open_stream(
            &sender,
            "127.0.0.1:1".parse().unwrap(),
            to_peer.clone() as SendFrame,
        )
        .await
        .expect("opens");
        let _lane = open_inbound(&receiver, stream.id);
        // The receiver ACKs the final in-order frame the moment it arrives
        // (it is "caught up"), so the loss has to be armed before that
        // frame is written. Afterwards the receiver owes nothing: its
        // pacing counter is reset and nothing is buffered, so only a reply
        // to a retransmitted duplicate can ever confirm the position.
        for i in 0..2u8 {
            stream.write_all(&[i; 4]).await.expect("write completes");
        }
        from_peer.drop_acks.store(1, Ordering::Relaxed);
        stream.write_all(&[2; 4]).await.expect("write completes");

        let flushed = tokio::time::timeout(Duration::from_secs(3), stream.flush()).await;
        assert!(
            flushed.is_ok(),
            "a duplicate must be answered so the sender's window drains"
        );
        let base = stream.state.lock().unwrap().base;
        assert_eq!(base, 3, "every frame is acknowledged");
    }

    /// Flow control: a writer that outruns its ACKs parks once
    /// [`SEND_WINDOW`] frames are unacked, and resumes when ACKs free the
    /// window. This is what keeps a fast writer from overrunning the peer's
    /// receive buffer — the burst loss that stalled every streaming
    /// transfer before ACKs existed. Pre-fix `poll_write` grew the egress
    /// queue without bound against the peer.
    #[tokio::test]
    async fn writer_parks_at_the_send_window_until_acks_free_it() {
        let sender = Arc::new(StreamTable::new());
        let receiver = Arc::new(StreamTable::new_with_side(StreamSide::Responder));
        let (to_peer, _from_peer) = Link::pair(sender.clone(), receiver.clone());
        // Hold every ACK: the window can only fill when nothing frees it.
        to_peer.hold_acks.store(true, Ordering::Relaxed);
        use tokio::io::AsyncWriteExt;
        let mut stream = open_stream(
            &sender,
            "127.0.0.1:1".parse().unwrap(),
            to_peer.clone() as SendFrame,
        )
        .await
        .expect("opens");
        // The lane holds the frames; the test's assertions read the
        // sender's side (window + parked write), so the receiver is only a
        // sink here. Held without reading: the lane is bounded (1024), the
        // test writes at most SEND_WINDOW+1 frames.
        let _lane = open_inbound(&receiver, stream.id);

        // Fill the window (SEND_WINDOW unacked, ACKs held).
        for i in 0..SEND_WINDOW as u32 {
            stream
                .write_all(&[i as u8; 4])
                .await
                .expect("window fills without parking");
        }
        // One more than the window must park (not error). The future is
        // held, not dropped: a dropped write_all loses the buffer. It is
        // awaited (not abandoned) once ACKs free the window.
        {
            let mut held_write = std::pin::pin!(stream.write_all(&[0x65u8; 4]));
            match tokio::time::timeout(Duration::from_millis(150), held_write.as_mut()).await {
                Ok(Ok(())) => panic!("write went through with a full window"),
                Ok(Err(e)) => panic!("parked write failed: {e}"),
                Err(_) => {} // parked, as required
            }
            // Release the held ACKs: the freed window wakes the parked
            // write and it completes.
            to_peer.hold_acks.store(false, Ordering::Relaxed);
            {
                let held = std::mem::take(&mut *to_peer.held_acks.lock().unwrap());
                let back = to_peer.back.lock().unwrap().clone().expect("reverse link");
                for ack in held {
                    let _ = back.try_send_frame(ack);
                }
            }
            tokio::time::timeout(Duration::from_secs(5), held_write.as_mut())
                .await
                .expect("ACKs free the window")
                .expect("window freed");
        }
        // Fully ACKed now: one more write goes through without parking.
        stream.write_all(&[0xFF; 4]).await.expect("window freed");
    }
    /// Protocol test: one lost DATA frame must NOT stall the stream. The
    /// sender's window parks at the gap until its retransmit timer fires,
    /// the resend fills the hole, and every byte arrives in order. This is
    /// the failure that deadlocked every streaming transfer before ACKs.
    #[tokio::test]
    async fn lost_data_frame_is_retransmitted_and_stream_completes() {
        let sender = Arc::new(StreamTable::new());
        let receiver = Arc::new(StreamTable::new_with_side(StreamSide::Responder));
        let (to_peer, _from_peer) = Link::pair(sender.clone(), receiver.clone());
        to_peer.drop_data.lock().unwrap().insert(3);
        use tokio::io::AsyncWriteExt;
        let mut stream = open_stream(
            &sender,
            "127.0.0.1:1".parse().unwrap(),
            to_peer.clone() as SendFrame,
        )
        .await
        .expect("opens");
        // The sender opens an odd id (initiator space); the peer's lane for
        // it is what the receiver reads.
        let mut lane = open_inbound(&receiver, stream.id);

        // Write 10 frames; seq 3 is lost on the wire.
        for i in 0..10u8 {
            stream.write_all(&[i; 4]).await.expect("write completes");
        }
        // Let the retransmit recover the loss.
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Everything the receiver got, in order, byte-exact.
        let mut got = Vec::new();
        while let Ok(msg) = lane.try_recv() {
            if let StreamMsg::Data(bytes) = msg {
                got.extend_from_slice(&bytes);
            }
        }
        let expect: Vec<u8> = (0..10u8).flat_map(|i| [i; 4]).collect();
        assert_eq!(got, expect, "every byte arrives exactly once, in order");

        // The lost frame was retransmitted: the link saw seq 3 twice.
        let sent = to_peer.sent.lock().unwrap();
        let seq3 = sent.iter().filter(|(k, s)| *k == DATA && *s == 3).count();
        assert_eq!(seq3, 2, "the lost seq was re-sent exactly once: {sent:?}");
    }

    /// #12 handoff, revised: burst overflow on a bounded lane never grows
    /// the lane and stays observable — but it is no longer LOSS. A reader
    /// pinned shut fills the lane (STREAM_QUEUE_CAP), the next in-order
    /// chunk is held in the one-slot `held`, and the rest of the burst
    /// parks in the bounded reorder window. Nothing is dropped: on this
    /// carrier nothing re-delivers, so a drop here used to kill the stream.
    /// The hold is counted (`stream_deferrals`) so congestion stays visible.
    #[tokio::test]
    async fn burst_overflow_is_held_and_counted_never_lost() {
        let table = Arc::new(StreamTable::new());
        let (events, mut rx) = tokio::sync::broadcast::channel(4096);
        table.observe("wg-test-0".to_string(), events);
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let send: SendFrame = Arc::new(StubSender);
        let stream = open_stream(&table, dst, send).await.expect("opens");
        // Pin the reader shut: never poll `stream`, so the lane must stay
        // bounded under the whole burst.
        let id = stream.id;
        let _stream = stream; // held, never read
        let burst = STREAM_QUEUE_CAP + 76;
        for seq in 0..burst as u32 {
            dispatch(&table, data_frame(id, seq, b"x")).expect("dispatches");
        }
        assert_eq!(table.stream_drops(), 0, "a slow reader never loses data");
        assert_eq!(table.stream_deferrals(), 1, "the one held chunk is counted");
        // No `Congested` event: `dropped` means DISCARDED, and nothing was.
        // A hold self-heals on the next read, so it is not a fault to
        // surface — but the event must never carry a false loss either.
        assert!(
            matches!(
                rx.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "a pure hold emits no loss event"
        );
        // The cursor is parked on the held seq: nothing was skipped.
        let entry = table.inner.lock().unwrap();
        let entry = entry.streams.get(&id).expect("lane alive");
        assert_eq!(
            entry.expect, STREAM_QUEUE_CAP as u32,
            "cursor stalls on the held seq, never advances past it"
        );
        assert!(
            entry.held.is_some(),
            "the in-order chunk is held for the reader"
        );
        assert!(
            entry.pending.len() <= REORDER_WINDOW as usize,
            "the reorder buffer stays bounded: {}",
            entry.pending.len()
        );
    }

    fn open_frame(id: u32) -> Vec<u8> {
        let dst = "127.0.0.1:1";
        let mut f = Vec::with_capacity(6 + dst.len());
        f.push(OPEN);
        f.extend_from_slice(&id.to_be_bytes());
        f.push(dst.len() as u8);
        f.extend_from_slice(dst.as_bytes());
        f
    }

    /// Stall-model contract (stream.rs 15-17: loss stalls a stream, never
    /// silent corruption): a Full on the expected seq must NOT advance the
    /// cursor past it — pre-fix the cursor advanced before try_send, so a
    /// chunk dropped on Full let its successor deliver in its place and the
    /// reader saw a silent hole. Fill the lane to its last slot, hit Full on
    /// the next in-order chunk, then drain: the reader must see every chunk
    /// in order with the held one after its predecessor — never a hole, and
    /// with no sender re-delivery (this carrier has none).
    #[tokio::test]
    async fn full_lane_stalls_cursor_no_hole() {
        use tokio::io::AsyncReadExt;
        let table = Arc::new(StreamTable::new());
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let send: SendFrame = Arc::new(StubSender);
        let mut stream = open_stream(&table, dst, send).await.expect("opens");
        let id = stream.id;
        // Fill the lane to its bound: seqs 0..=cap-1 queue in order, cursor
        // ends at cap.
        for seq in 0..STREAM_QUEUE_CAP as u32 {
            dispatch(&table, data_frame(id, seq, b"x")).expect("dispatches");
        }
        // Next in-order chunk hits Full: held, cursor stays, nothing lost.
        dispatch(&table, data_frame(id, STREAM_QUEUE_CAP as u32, b"late"))
            .expect("full lane holds, not errors");
        assert_eq!(table.stream_drops(), 0, "a held chunk is not a drop");
        // Drain exactly one chunk so exactly one slot frees.
        let mut first = [0u8; 1];
        let n = stream.read(&mut first).await.expect("one chunk");
        assert_eq!(&first[..n], b"x", "first in-order chunk");
        // The reader's own take released the held chunk — no re-delivery.
        // Drain the rest byte-wise until the lane goes quiet: the tail must
        // be the last pre-hold in-order chunk then the held chunk — N then
        // N+1, no hole.
        let mut got: Vec<u8> = Vec::new();
        let deadline = Duration::from_millis(300);
        loop {
            let mut chunk = [0u8; 1];
            match tokio::time::timeout(deadline, stream.read(&mut chunk)).await {
                Ok(Ok(1)) => got.push(chunk[0]),
                _ => break,
            }
        }
        assert!(
            got.len() >= 5 && &got[got.len() - 5..] == b"xlate",
            "tail is the cap-1 chunk then the held chunk, no hole: {:?}",
            String::from_utf8_lossy(&got[got.len().saturating_sub(10)..])
        );
        assert_eq!(
            got.len(),
            STREAM_QUEUE_CAP + 3,
            "every chunk was delivered exactly once: {} bytes",
            got.len()
        );
        assert_eq!(table.stream_drops(), 0, "nothing was ever lost");
    }

    /// Local congestion must not lose data. A `Full` lane on the IN-ORDER
    /// seq is a slow reader, not a lost frame: the chunk is held and
    /// delivered as soon as the reader drains one slot — no sender
    /// re-delivery needed. Pre-fix this failed: the frame was dropped and
    /// the cursor parked on it forever, so a reader that briefly fell
    /// behind killed its own stream.
    #[tokio::test]
    async fn full_lane_holds_in_order_chunk_and_delivers_on_drain() {
        use tokio::io::AsyncReadExt;
        let table = Arc::new(StreamTable::new());
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let send: SendFrame = Arc::new(StubSender);
        let mut stream = open_stream(&table, dst, send).await.expect("opens");
        let id = stream.id;
        // Fill the lane to its bound.
        for seq in 0..STREAM_QUEUE_CAP as u32 {
            dispatch(&table, data_frame(id, seq, b"x")).expect("dispatches");
        }
        // One more IN-ORDER chunk hits Full: held, never dropped.
        dispatch(&table, data_frame(id, STREAM_QUEUE_CAP as u32, b"held"))
            .expect("full lane holds, not errors");
        assert_eq!(
            table.stream_drops(),
            0,
            "a slow reader is congestion, not loss"
        );
        assert!(
            table.stream_deferrals() >= 1,
            "the hold is counted (observable congestion)"
        );
        // Drain the whole lane byte-wise: every original chunk arrives, then
        // the held chunk follows in order — no hole, no re-delivery.
        let mut got: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8];
        let deadline = Duration::from_secs(2);
        loop {
            match tokio::time::timeout(deadline, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => got.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        assert_eq!(
            got.len(),
            STREAM_QUEUE_CAP + 4,
            "every queued chunk plus the held one is delivered: {} bytes",
            got.len()
        );
        assert!(
            got.ends_with(b"xheld"),
            "the held chunk follows its predecessor in order: {:?}",
            String::from_utf8_lossy(&got[got.len().saturating_sub(10)..])
        );
        assert_eq!(table.stream_drops(), 0, "nothing was ever lost");
    }

    #[test]
    fn stream_table_caps_concurrent_opens() {
        // Peer-space ids only (finding 3 parity): the default table is
        // initiator-side (odd space), so inbound OPENs must use even ids.
        let table = StreamTable::new();
        for i in 0..MAX_STREAMS as u32 {
            dispatch(&table, open_frame(i * 2)).expect("opens within cap");
        }
        assert_eq!(table.stream_drops(), 0);
        for i in 0..50u32 {
            let id = (MAX_STREAMS as u32 + i) * 2;
            dispatch(&table, open_frame(id)).expect("over-cap OPENs drop, not error");
        }
        assert_eq!(table.stream_drops(), 50, "flood beyond cap is counted");
        assert_eq!(
            table.inner.lock().unwrap().streams.len(),
            MAX_STREAMS,
            "table stays bounded"
        );
    }

    /// The OUTBOUND side of the same cap must decide before anything goes
    /// on the wire. It checked the table after sending OPEN, so a full
    /// local table still told the peer to open a lane for an id that then
    /// got no stream and no FIN: the peer's table leaked a dead lane per
    /// attempt until its own cap silently dropped OPENs.
    #[tokio::test]
    async fn full_table_opens_no_stream_and_sends_no_open() {
        let table = Arc::new(StreamTable::new());
        // The default table allocates the odd id space, so inbound OPENs
        // (the peer's space) must be even to be accepted.
        for i in 0..MAX_STREAMS as u32 {
            dispatch(&table, open_frame(i * 2)).expect("fills the table");
        }
        assert_eq!(table.inner.lock().unwrap().streams.len(), MAX_STREAMS);
        let sender = Arc::new(RecordingSender::default());
        let opened = open_stream(
            &table,
            "127.0.0.1:1".parse().unwrap(),
            sender.clone() as SendFrame,
        )
        .await;
        assert!(
            opened.is_err(),
            "a full table refuses a new outbound stream"
        );
        if let Ok(stream) = opened {
            drop(stream);
        }
        assert!(
            sender.frames.lock().unwrap().is_empty(),
            "a refused open must not announce a stream to the peer: {:?}",
            sender.frames.lock().unwrap()
        );
    }

    /// Frame sender that records what went on the wire.
    #[derive(Default)]
    struct RecordingSender {
        frames: std::sync::Mutex<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl FrameSender for RecordingSender {
        async fn send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            self.frames.lock().unwrap().push(frame[0]);
            Ok(())
        }
        fn try_send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            self.frames.lock().unwrap().push(frame[0]);
            Ok(())
        }
        fn congestion_waiter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    #[test]
    fn wrap_ip_round_trips_with_valid_checksum() {
        // #15 changed the constructor (extend, no pre-zeroing): pin the
        // exact wire layout — IPv4/253 envelope, correct total length and
        // header checksum — so the perf rewrite cannot rot the framing.
        let frame = b"\x02hello".to_vec();
        let pkt = wrap_ip(&frame);
        assert_eq!(pkt.len(), 20 + frame.len());
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[9], CHANNEL_IP_PROTO);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, pkt.len());
        let sum: u32 = pkt[..20]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        let mut sum = sum;
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xFFFF, "checksum validates");
        assert_eq!(unwrap_ip(&pkt), Some(frame.as_slice()));
    }

    /// Gate sender for the poll_write regression: refuses the FIRST
    /// DATA `try_send_frame` (once, via a swap gate — never again), then
    /// accepts everything. Records every accepted frame verbatim so the
    /// test can assert the receiver-visible seq sequence.
    struct CongestedOnceSender {
        refused: AtomicBool,
        accepted: Mutex<Vec<Vec<u8>>>,
    }

    impl CongestedOnceSender {
        fn new() -> Self {
            CongestedOnceSender {
                refused: AtomicBool::new(false),
                accepted: Mutex::new(Vec::new()),
            }
        }

        fn accepted_frames(&self) -> Vec<Vec<u8>> {
            self.accepted.lock().unwrap().clone()
        }

        fn accepted_data_frames(&self) -> Vec<Vec<u8>> {
            self.accepted_frames()
                .into_iter()
                .filter(|f| f.first() == Some(&DATA))
                .collect()
        }

        fn accepted_seqs(&self) -> Vec<u32> {
            self.accepted_data_frames()
                .iter()
                .map(|f| u32::from_be_bytes(f[5..9].try_into().expect("DATA header is 8 bytes")))
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl FrameSender for CongestedOnceSender {
        async fn send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            self.try_send_frame(frame)
        }
        fn try_send_frame(&self, frame: Vec<u8>) -> Result<(), HopError> {
            // Refuse exactly the first DATA frame, then accept everything
            // (OPEN/FIN included). A swap gate, not arithmetic: the counter
            // must never wrap back into refusing.
            if frame.first() == Some(&DATA) && !self.refused.swap(true, Ordering::Relaxed) {
                return Err(HopError::overloaded("wg-test-0", "egress queue full"));
            }
            self.accepted.lock().unwrap().push(frame);
            Ok(())
        }
        fn congestion_waiter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
            Box::pin(async {})
        }
    }

    /// Finding 2 regression: a seq consumed before `try_send_frame` on egress
    /// backpressure dropped the frame but kept the seq — the receiver's
    /// in-order cursor parked on the hole forever (no sender re-delivery at
    /// this layer). The seq must be committed ONLY on an accepted frame, and
    /// the retried frame must be byte-identical (same seq, same payload).
    /// Pre-fix this failed: the refused first write consumed seq 0 and the
    /// retry sent seq 1, so the accepted DATA seqs ran [1, 2]; post-fix the
    /// retry reuses seq 0 and they run [0, 1] contiguous.
    #[tokio::test]
    async fn poll_write_backpressure_does_not_consume_seq() {
        use tokio::io::AsyncWriteExt;
        let table = Arc::new(StreamTable::new());
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let sender = Arc::new(CongestedOnceSender::new());
        let send: SendFrame = sender.clone();
        let mut stream = open_stream(&table, dst, send).await.expect("opens");

        // First DATA write: refused with backpressure once, retried with the
        // SAME seq after the (immediate) congestion waiter, then accepted.
        stream
            .write_all(b"first")
            .await
            .expect("first write completes after the congestion waiter");
        // Second write: uncontended.
        stream
            .write_all(b"second")
            .await
            .expect("second write completes");
        let _ = stream; // FIN attempt rides the always-accepting sender

        let data_frames = sender.accepted_data_frames();
        assert_eq!(
            data_frames
                .iter()
                .map(|f| f[9..].to_vec())
                .collect::<Vec<_>>(),
            vec![b"first".to_vec(), b"second".to_vec()],
            "exactly the two DATA payloads were accepted, in order"
        );
        let seqs = sender.accepted_seqs();
        assert_eq!(seqs, vec![0, 1], "receiver sees contiguous seqs: {seqs:?}");
    }

    /// Finding 3: stream ids are split into disjoint parity spaces — the
    /// handshake initiator allocates odd ids, the responder even — so both
    /// ends can dial outward through one tunnel without collision. Asserts
    /// the allocator's parity per side and that locally allocated ids always
    /// stay in their own space.
    #[test]
    fn stream_ids_split_by_parity_per_side() {
        for side in [StreamSide::Initiator, StreamSide::Responder] {
            let table = StreamTable::new_with_side(side);
            let expected_parity = match side {
                StreamSide::Initiator => 1,
                StreamSide::Responder => 0,
            };
            for i in 0..100u32 {
                let id = fresh_id(&table);
                assert_eq!(
                    id & 1,
                    expected_parity,
                    "{side:?} allocates only its parity space (id {id}, i {i})"
                );
            }
        }
        // Wrapping preserves parity through the full u32 space (u32::MAX is
        // odd → next initiator id wraps to 1, still odd).
        let table = StreamTable::new_with_side(StreamSide::Initiator);
        table.next_id.store(u32::MAX - 2, Ordering::Relaxed);
        assert_eq!(fresh_id(&table), u32::MAX - 2);
        assert_eq!(fresh_id(&table), u32::MAX);
        assert_eq!(fresh_id(&table), 1, "wrap keeps the odd space");
    }

    /// Finding 3, inbound side: a remote OPEN naming a locally allocated id
    /// (our parity space) must NOT create a lane in our space — it is
    /// rejected and counted. Pre-fix a peer OPEN for an id we had not yet
    /// allocated created a squatter lane in the shared namespace, so our
    /// next `open_stream` allocation (same counter!) collided with it and
    /// the two logical streams cross-wired. With the parity split the
    /// guard is defense-in-depth: a well-behaved peer never OPENs in our
    /// space; a buggy one fails closed here instead of corrupting lanes.
    /// Also asserts the complementary space is accepted.
    #[tokio::test]
    async fn inbound_open_in_local_parity_space_is_rejected_and_counted() {
        // Default table = initiator side (odd local space).
        let table = Arc::new(StreamTable::new());
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let send: SendFrame = Arc::new(StubSender);
        let stream = open_stream(&table, dst, send).await.expect("opens");
        assert_eq!(stream.id & 1, 1, "initiator allocates odd ids");
        let local_id = stream.id;

        // Peer OPEN in OUR space (odd, not yet allocated by us): rejected,
        // counted, and NO lane created — our space stays ours.
        let squatter = local_id + 2;
        dispatch(&table, open_frame(squatter)).expect("rejection is not an error");
        assert_eq!(
            table.rejected_opens(),
            1,
            "remote OPEN in our space is counted"
        );
        assert!(
            !table.inner.lock().unwrap().streams.contains_key(&squatter),
            "rejected OPEN must not create a lane in our space"
        );

        // Peer OPEN in the complementary (even) space: accepted normally.
        dispatch(&table, open_frame(local_id - 1)).expect("peer-space OPEN accepted");
        assert_eq!(
            table.rejected_opens(),
            1,
            "peer-space OPEN is not a rejection"
        );
        assert!(table
            .inner
            .lock()
            .unwrap()
            .streams
            .contains_key(&(local_id - 1)));

        // And our own allocation can never land on an even (peer) id that a
        // peer lane occupies: next fresh id keeps the odd parity.
        let next = fresh_id(&table);
        assert_eq!(next & 1, 1, "local allocation stays in the odd space");
        assert_ne!(next, local_id - 1, "never collides with a peer lane");
    }

    /// Finding 4: DATA beyond the reorder window (>1024 ahead of expect) can
    /// never be re-ordered into place (the cursor advances only via
    /// contiguous delivery) — it must be counted as congestion, not
    /// silently vanished. Pre-fix the drop was uncounted.
    #[tokio::test]
    async fn data_beyond_reorder_window_is_counted_as_drop() {
        let table = Arc::new(StreamTable::new());
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let send: SendFrame = Arc::new(StubSender);
        let stream = open_stream(&table, dst, send).await.expect("opens");
        let id = stream.id;
        let _stream = stream; // lane held shut

        // Exactly one window ahead: buffered, not a drop.
        dispatch(&table, data_frame(id, REORDER_WINDOW - 1, b"edge")).expect("dispatches");
        assert_eq!(table.stream_drops(), 0, "last in-window seq is buffered");
        // One past the window: dropped and counted.
        dispatch(&table, data_frame(id, REORDER_WINDOW, b"too far")).expect("dispatches");
        assert_eq!(
            table.stream_drops(),
            1,
            "beyond-window DATA is counted congestion"
        );
        // The beyond-window chunk must not be buffered anywhere (only the
        // in-window 1023 sits in pending).
        let pending = table
            .inner
            .lock()
            .unwrap()
            .streams
            .get(&id)
            .expect("lane alive")
            .pending
            .clone();
        assert_eq!(
            pending.keys().copied().collect::<Vec<_>>(),
            vec![REORDER_WINDOW - 1],
            "only the in-window seq is pending; the beyond-window chunk left nothing"
        );
    }
}
