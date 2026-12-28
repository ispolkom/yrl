//! The reliable session layer (docs/RESILIENCE.md): numbered frames that survive the loss of the connection under them.
//! A `Link` belongs to a SESSION, not to a TCP connection. Frames pushed into it get a sequence number and are kept until the other side confirms them;
//! a connection (`drive`) sends what the other side has not confirmed, and delivers what arrives exactly once and in order. A new connection continues where the old one stopped.
use crate::session::{write_msg, Secure};
use crate::wire::Frame;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch, Notify};

pub const SEQ: u8 = 40;
pub const ACK: u8 = 41;
pub const SESSION: u8 = 42;
pub const RESUME: u8 = 43;
pub const LINK_PING: u8 = 44;
pub const LINK_PONG: u8 = 45;
pub const RESUMED: u8 = 46;
pub const RESUME_REFUSED: u8 = 47;

pub const SID_LEN: usize = 16;
/// unconfirmed bytes a side may hold; beyond this the producer waits (back-pressure), nothing is dropped and memory does not grow
pub const DEFAULT_WINDOW: usize = 8 << 20;
/// the receiver confirms after this many frames, or after `ACK_DELAY` when it is idle
const ACK_EVERY: u64 = 16;
const ACK_DELAY: Duration = Duration::from_millis(20);
/// Space that bulk/normal producers cannot consume, so one saturated file transfer cannot prevent
/// control and interactive frames from entering the same globally bounded window.
const MAX_INTERACTIVE_RESERVE: usize = 256 << 10;
const SEQUENCE_LEN: usize = std::mem::size_of::<u64>();
// A Link packet carries the encoded inner frame below an outer frame header and sequence.
const MAX_LINK_FRAME: usize = crate::wire::MAX_FRAME - crate::wire::FRAME_HEADER_LEN - SEQUENCE_LEN;

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// another connection took the session over
    Superseded,
    /// the session was closed (by us or by the other side's order)
    Closed,
    /// nothing was heard for too long
    Dead,
    /// the connection broke
    Io,
    /// the other side broke the rules (a gap in numbers, a confirmation of what was never sent, a frame that does not belong here)
    Protocol,
}

#[derive(Debug)]
pub struct LinkClosed;

struct St {
    next_seq: u64,
    unacked: VecDeque<(u64, HeldFrame)>,
    pending_interactive: VecDeque<HeldFrame>,
    pending_normal: VecDeque<HeldFrame>,
    pending_bulk: VecDeque<HeldFrame>,
    bytes: usize,
    reserved: usize,
    expected_in: u64,
    ack_told: u64,
    closed: bool,
    pong_due: bool,
}

impl St {
    fn has_room(&self, len: usize, limit: usize, window: usize) -> bool {
        let occupied = self.bytes.saturating_add(self.reserved);
        // Keep the historical escape hatch for a window smaller than a legal frame.
        // An encoder already using that escape hatch blocks all other encoders.
        occupied.saturating_add(len) <= limit || (occupied == 0 && len > window)
    }
}

/// Occupies local window space without exposing an unfinished frame to the writer.
struct QueueReservation<'a> {
    link: &'a Link,
    len: usize,
}

impl QueueReservation<'_> {
    fn enqueue(mut self, held: HeldFrame) -> Result<(), LinkClosed> {
        let mut s = self.link.st.lock().unwrap();
        let len = std::mem::take(&mut self.len);
        s.reserved -= len;
        if s.closed {
            return Err(LinkClosed);
        }
        s.bytes += len;
        match held.priority {
            Priority::Interactive => s.pending_interactive.push_back(held),
            Priority::Normal => s.pending_normal.push_back(held),
            Priority::Bulk => s.pending_bulk.push_back(held),
        }
        drop(s);
        self.link.wake.notify_one();
        Ok(())
    }
}

impl Drop for QueueReservation<'_> {
    fn drop(&mut self) {
        if self.len != 0 {
            self.link.st.lock().unwrap().reserved -= self.len;
            self.link.space.notify_waiters();
        }
    }
}

struct EncodedFrame {
    bytes: Vec<u8>,
    _memory: Option<crate::resources::LinkMemoryPermit>,
}

struct HeldFrame {
    data: Arc<EncodedFrame>,
    priority: Priority,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Priority {
    Interactive,
    Normal,
    Bulk,
}

fn priority(f: &Frame) -> Priority {
    priority_kind(f.kind)
}

fn priority_kind(kind: u8) -> Priority {
    // Completion must stay behind its payload in the same ordered queue.
    if kind == crate::filewire::FILE_DATA || kind == crate::filewire::FILE_END {
        Priority::Bulk
    } else if matches!(
        kind,
        crate::wire::PING
            | crate::wire::PONG
            | crate::wire::EXEC_REQ
            | crate::wire::STDOUT
            | crate::wire::STDERR
            | crate::wire::EXIT
            | crate::wire::ERROR
            | crate::wire::CLOSE
            | crate::wire::OP_STATUS
            | crate::wire::OP_STATUS_RESULT
            | crate::wire::OP_ACCEPTED
            | crate::wire::OP_RESULT_ACK
            | crate::wire::PTY_OPEN
            | crate::wire::PTY_IN
            | crate::wire::PTY_OUT
            | crate::wire::PTY_RESIZE
            | crate::wire::PTY_EXIT
            | crate::wire::PTY_CLOSE
            | crate::tunwire::TUN_OPEN
            | crate::tunwire::TUN_READY
            | crate::tunwire::TUN_DATA
            | crate::tunwire::TUN_EOF
            | crate::tunwire::TUN_CLOSE
            | crate::stepup_wire::STEPUP_BEGIN
            | crate::stepup_wire::STEPUP_CHALLENGE
            | crate::stepup_wire::STEPUP_PROOF
            | crate::stepup_wire::STEPUP_RESULT
            | crate::filewire::FILE_PUT
            | crate::filewire::FILE_CREATE
            | crate::filewire::FILE_CREATE_SUPPORT
            | crate::filewire::FILE_GET
            | crate::filewire::FILE_READY
            | crate::filewire::FILE_ABORT
    ) {
        Priority::Interactive
    } else {
        Priority::Normal
    }
}

pub struct Link {
    st: Mutex<St>,
    wake: Notify,
    space: Notify,
    window: usize,
    budget: Option<crate::resources::LinkBudget>,
    epoch: watch::Sender<u64>,
    closed: watch::Sender<bool>,
}

impl Link {
    pub fn new(window: usize) -> Arc<Link> {
        Self::with_budget(window, None)
    }

    pub fn new_budgeted(window: usize, budget: crate::resources::LinkBudget) -> Arc<Link> {
        Self::with_budget(window, Some(budget))
    }

    fn with_budget(window: usize, budget: Option<crate::resources::LinkBudget>) -> Arc<Link> {
        Arc::new(Link {
            st: Mutex::new(St { next_seq: 0, unacked: VecDeque::new(), pending_interactive: VecDeque::new(), pending_normal: VecDeque::new(), pending_bulk: VecDeque::new(), bytes: 0, reserved: 0, expected_in: 0, ack_told: 0, closed: false, pong_due: false }),
            wake: Notify::new(),
            space: Notify::new(),
            window,
            budget,
            epoch: watch::channel(0).0,
            closed: watch::channel(false).0,
        })
    }

    /// queue a frame for the other side; waits while too much is unconfirmed
    pub async fn push(&self, f: &Frame) -> Result<(), LinkClosed> {
        let len = f.encoded_len().map_err(|_| LinkClosed)?;
        if len > MAX_LINK_FRAME {
            return Err(LinkClosed);
        }
        let priority = priority(f);
        let reserve = (self.window / 8).min(MAX_INTERACTIVE_RESERVE);
        let limit = if priority == Priority::Interactive { self.window } else { self.window.saturating_sub(reserve) };
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let has_local_room = {
                let s = self.st.lock().unwrap();
                if s.closed {
                    return Err(LinkClosed);
                }
                s.has_room(len, limit, self.window)
            };
            if !has_local_room {
                notified.await;
                continue;
            }
            let memory = match &self.budget {
                Some(budget) => {
                    let mut closed = self.closed.subscribe();
                    if *closed.borrow_and_update() {
                        return Err(LinkClosed);
                    }
                    tokio::select! {
                        p = budget.reserve(len, priority == Priority::Interactive) => Some(p.map_err(|_| LinkClosed)?),
                        _ = closed.changed() => return Err(LinkClosed),
                    }
                }
                None => None,
            };
            let mut s = self.st.lock().unwrap();
            if s.closed {
                return Err(LinkClosed);
            }
            if !s.has_room(len, limit, self.window) {
                drop(s); // another producer used the local window while the global permit was awaited
                drop(memory);
                continue;
            }
            s.reserved += len;
            let reserved = QueueReservation { link: self, len };
            drop(s);

            // Both admissions hold, but copying one legal frame does not
            // prevent the writer or another admitted producer from making progress.
            let bytes = f.encode().map_err(|_| LinkClosed)?;
            // The queue and writer may both own the encoded bytes.
            // Releasing either reference alone must not release their charge.
            let held = HeldFrame { data: Arc::new(EncodedFrame { bytes, _memory: memory }), priority };
            return reserved.enqueue(held);
        }
    }

    pub fn close(&self) {
        let mut s = self.st.lock().unwrap();
        s.closed = true;
        s.unacked.clear();
        s.pending_interactive.clear();
        s.pending_normal.clear();
        s.pending_bulk.clear();
        s.bytes = 0;
        drop(s);
        self.wake.notify_one();
        self.space.notify_waiters();
        self.epoch.send_modify(|e| *e += 1);
        self.closed.send_replace(true);
    }

    pub fn is_closed(&self) -> bool {
        self.st.lock().unwrap().closed
    }

    /// Observe terminal closure even when no further frame or timer tick occurs.
    pub(crate) async fn wait_closed(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// (next number to send, next number expected from the peer): what a RESUME exchanges
    pub fn positions(&self) -> (u64, u64) {
        let s = self.st.lock().unwrap();
        (s.next_seq, s.expected_in)
    }

    pub fn unconfirmed(&self) -> (usize, usize) {
        let s = self.st.lock().unwrap();
        (s.unacked.len() + s.pending_interactive.len() + s.pending_normal.len() + s.pending_bulk.len(), s.bytes)
    }

    fn deliver(&self, seq: u64, inner: &[u8]) -> Result<Option<Frame>, ()> {
        let mut s = self.st.lock().unwrap();
        if seq < s.expected_in {
            return Ok(None); // already had it: a retransmission after a reconnect
        }
        if seq > s.expected_in {
            return Err(()); // the connection is ordered: a gap can only be a broken peer
        }
        let f = Frame::decode(inner).map_err(|_| ())?;
        s.expected_in += 1;
        Ok(Some(f))
    }

    /// the peer confirms everything below `n`
    fn on_ack(&self, n: u64) -> Result<(), ()> {
        let mut s = self.st.lock().unwrap();
        if n > s.next_seq {
            return Err(()); // a confirmation of something never sent
        }
        let mut freed = false;
        while s.unacked.front().is_some_and(|(q, _)| *q < n) {
            let (_, b) = s.unacked.pop_front().unwrap();
            s.bytes -= b.data.bytes.len();
            freed = true;
        }
        drop(s);
        if freed {
            self.space.notify_waiters();
        }
        Ok(())
    }

    fn next_action(&self, cursor: &mut u64, idle_ack_due: bool) -> Action {
        let mut s = self.st.lock().unwrap();
        if s.closed {
            return Action::Stop;
        }
        if s.pong_due {
            s.pong_due = false;
            return Action::Pong;
        }
        let owed = s.expected_in - s.ack_told;
        if owed >= ACK_EVERY || (owed > 0 && idle_ack_due) {
            s.ack_told = s.expected_in;
            return Action::Ack(s.expected_in);
        }
        if let Some((front, _)) = s.unacked.front() {
            if *cursor < *front {
                return Action::Bad; // the peer went back on what it had confirmed
            }
            if let Some((q, b)) = s.unacked.get((*cursor - *front) as usize) {
                debug_assert_eq!(*q, *cursor);
                *cursor += 1;
                return Action::Send(*q, b.data.clone(), b.priority);
            }
        }
        let inner = s.pending_interactive.pop_front().or_else(|| s.pending_normal.pop_front()).or_else(|| s.pending_bulk.pop_front());
        if let Some(inner) = inner {
            let seq = s.next_seq;
            s.next_seq += 1;
            *cursor += 1;
            let data = inner.data.clone();
            let priority = inner.priority;
            s.unacked.push_back((seq, inner));
            return Action::Send(seq, data, priority);
        }
        Action::Idle
    }
}

enum Action {
    Send(u64, Arc<EncodedFrame>, Priority),
    Ack(u64),
    Pong,
    Idle,
    Stop,
    Bad,
}

pub struct DriveOptions {
    /// nothing received for this long: the connection is dead
    pub dead_after: Duration,
    /// the side that wants to notice a dead link sends a probe when idle this long
    pub ping_every: Option<Duration>,
}

fn env(kind: u8, payload: Vec<u8>) -> Frame {
    Frame::new(kind, 0, payload)
}

/// Runs one connection of the session until it ends. `peer_expected` is what the other side said it already has (from RESUME / RESUMED, or 0 for a new session).
/// Everything the other side sends is delivered to `sink` exactly once and in order.
pub async fn drive<R, W>(link: &Arc<Link>, mut rd: R, mut wr: W, sec: Arc<Secure>, sink: mpsc::Sender<Frame>, peer_expected: u64, opt: &DriveOptions, network: Option<crate::network::NetworkFlow>) -> End
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    // take the session over: any older connection is told to stop
    let mut epoch_rx = link.epoch.subscribe();
    let my_epoch = {
        let mut e = 0;
        link.epoch.send_modify(|v| {
            *v += 1;
            e = *v;
        });
        e
    };
    epoch_rx.mark_unchanged();
    if link.on_ack(peer_expected).is_err() {
        return End::Protocol;
    }
    let sec_w = sec.clone();
    let writer = async {
        let mut cursor = peer_expected;
        let mut last_sent = Instant::now();
        let mut idle_due = false;
        loop {
            let act = link.next_action(&mut cursor, idle_due);
            let (sealed, interactive) = match act {
                Action::Stop => return End::Closed,
                Action::Bad => return End::Protocol,
                Action::Send(q, inner, priority) => {
                    (
                        sec_w.seal_parts(SEQ, 0, &[&q.to_be_bytes(), &inner.bytes]),
                        priority == Priority::Interactive,
                    )
                }
                Action::Ack(n) => (sec_w.seal(&env(ACK, n.to_be_bytes().to_vec())), true),
                Action::Pong => (sec_w.seal(&env(LINK_PONG, vec![])), true),
                Action::Idle => {
                    let ping_in = opt.ping_every.map(|p| p.saturating_sub(last_sent.elapsed()));
                    tokio::select! {
                        _ = link.wake.notified() => {}
                        _ = tokio::time::sleep(ACK_DELAY) => idle_due = true,
                        _ = async { match ping_in { Some(d) => tokio::time::sleep(d).await, None => std::future::pending().await } } => {
                            let Ok(m) = sec_w.seal(&env(LINK_PING, vec![])) else { return End::Protocol };
                            if write_network_msg(&mut wr, &m, network.as_ref(), true).await.is_err() {
                                return End::Io;
                            }
                            last_sent = Instant::now();
                        }
                    }
                    continue;
                }
            };
            idle_due = false;
            let Ok(m) = sealed else { return End::Protocol };
            if write_network_msg(&mut wr, &m, network.as_ref(), interactive).await.is_err() {
                return End::Io;
            }
            last_sent = Instant::now();
        }
    };
    let reader = async {
        let mut msg = Vec::new();
        loop {
            match tokio::time::timeout(opt.dead_after, crate::session::read_msg_into(&mut rd, &mut msg)).await {
                Err(_) => return End::Dead,
                Ok(Err(_)) => return End::Io,
                Ok(Ok(())) => {}
            }
            let Ok(f) = sec.open(&msg) else { return End::Protocol };
            if let Some(network) = network.as_ref() {
                let interactive = match f.kind {
                    SEQ if f.payload.len() >= 9 => priority_kind(f.payload[8]) == Priority::Interactive,
                    _ => true,
                };
                if network.charge(msg.len() + 2, interactive).await.is_err() { return End::Io }
            }
            match f.kind {
                SEQ => {
                    if f.payload.len() < 8 + 5 {
                        return End::Protocol;
                    }
                    let seq = u64::from_be_bytes(f.payload[..8].try_into().unwrap());
                    // room first, then the decision, with no waiting in between: a connection cut at any moment must never
                    // leave a frame counted as delivered that the consumer did not get
                    let Ok(permit) = sink.reserve().await else { return End::Closed };
                    match link.deliver(seq, &f.payload[8..]) {
                        Err(()) => return End::Protocol,
                        Ok(None) => {}
                        Ok(Some(fr)) => {
                            permit.send(fr);
                            link.wake.notify_one(); // an acknowledgement may be due
                        }
                    }
                }
                ACK => {
                    let Ok(b) = <[u8; 8]>::try_from(f.payload.as_slice()) else { return End::Protocol };
                    if link.on_ack(u64::from_be_bytes(b)).is_err() {
                        return End::Protocol;
                    }
                }
                LINK_PING => {
                    link.st.lock().unwrap().pong_due = true;
                    link.wake.notify_one();
                }
                LINK_PONG => {}
                _ => return End::Protocol,
            }
        }
    };
    let superseded = async {
        loop {
            if epoch_rx.changed().await.is_err() {
                return End::Closed;
            }
            if *epoch_rx.borrow() != my_epoch {
                return if link.is_closed() { End::Closed } else { End::Superseded };
            }
        }
    };
    tokio::select! {
        e = writer => e,
        e = reader => e,
        e = superseded => e,
    }
}

async fn write_network_msg<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8], network: Option<&crate::network::NetworkFlow>, interactive: bool) -> std::io::Result<()> {
    let Some(network) = network else { return write_msg(w, data).await };
    use tokio::io::AsyncWriteExt;
    if data.is_empty() || data.len() > u16::MAX as usize {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad message length"));
    }
    let prefix = (data.len() as u16).to_be_bytes();
    network.write_length_prefixed(w, &prefix, data, interactive).await?;
    w.flush().await
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use crate::resources::{ResourceLimits, ResourceManager};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_mixed_producers_preserve_window_and_release_all_charges() {
        let manager = Arc::new(ResourceManager::default());
        let session = manager.try_session(b"test-key", "test-account", 1, 1, 1).unwrap();
        let window = 32 * 1024;
        let link = Link::new_budgeted(window, session.link_budget());
        let mut producers = tokio::task::JoinSet::new();
        const PRODUCERS: usize = 4;
        const PER_PRODUCER: usize = 80;
        for stream in 0..PRODUCERS {
            let tx = link.clone();
            producers.spawn(async move {
                // A fixed priority per stream permits checking its FIFO order.
                let kind = if stream % 2 == 0 { crate::wire::PING } else { crate::filewire::FILE_DATA };
                for order in 0..PER_PRODUCER {
                    let mut payload = vec![0; 4096 + (order % 3) * 1024];
                    payload[0] = order as u8;
                    tx.push(&Frame::new(kind, stream as u32, payload)).await.unwrap();
                }
            });
        }
        let mut cursor = 0;
        let mut next = [0; PRODUCERS];
        tokio::time::timeout(Duration::from_secs(8), async {
            while next.iter().sum::<usize>() < PRODUCERS * PER_PRODUCER {
                let ready = link.wake.notified();
                tokio::pin!(ready);
                ready.as_mut().enable();
                match link.next_action(&mut cursor, false) {
                    Action::Send(seq, frame, _) => {
                        let decoded = Frame::decode(&frame.bytes).unwrap();
                        let stream = decoded.stream as usize;
                        assert_eq!(decoded.payload[0] as usize, next[stream]);
                        next[stream] += 1;
                        let s = link.st.lock().unwrap();
                        assert!(s.bytes + s.reserved <= window);
                        drop(s);
                        link.on_ack(seq + 1).unwrap();
                    }
                    Action::Idle => ready.await,
                    _ => panic!("unexpected action in local queue fixture"),
                }
            }
            while let Some(done) = producers.join_next().await {
                done.unwrap();
            }
        }).await.unwrap();
        assert_eq!(next, [PER_PRODUCER; PRODUCERS]);
        assert_eq!(link.unconfirmed(), (0, 0));
        assert_eq!(link.st.lock().unwrap().reserved, 0);
        assert_eq!(manager.usage().link_bytes, 0);
    }

    async fn exercise_duplex_data_path(policy: crate::crypto_profile::Policy) {
        use crate::crypto_profile::Context;
        use crate::keys::Authorized;
        let left_identity = crate::key_types::generate();
        let right_identity = crate::key_types::generate();
        let allowed = [Authorized { public: left_identity.public.clone(), label: "fixture".into(), rights: vec![] }];
        let (mut a, mut b) = tokio::io::duplex(8 << 10);
        let exercise = async {
            let (left_secure, right_secure) = tokio::join!(
                crate::session::client_handshake_context(
                    &mut a, &left_identity, &right_identity.public, 2, Context::Executor, policy.clone(),
                ),
                crate::session::server_handshake_open_context(
                    &mut b, &right_identity, &allowed, 2, false, Context::Executor, policy.clone(),
                ),
            );
            let left_secure = Arc::new(left_secure.unwrap());
            let right_secure = Arc::new(right_secure.unwrap().0);
            assert_eq!(left_secure.profile(), policy.minimum);
            assert_eq!(right_secure.profile(), policy.minimum);

            let resources = Arc::new(ResourceManager::default());
            let ls = resources.try_session(b"left-key", "left", 2, 1, 1).unwrap();
            let rs = resources.try_session(b"right-key", "right", 2, 1, 1).unwrap();
            let ln = resources.try_network_connection(b"left-key", "left").unwrap();
            let rn = resources.try_network_connection(b"right-key", "right").unwrap();
            let left = Link::new_budgeted(DEFAULT_WINDOW, ls.link_budget());
            let right = Link::new_budgeted(DEFAULT_WINDOW, rs.link_budget());
            let (to_left, mut left_rx) = mpsc::channel(16);
            let (to_right, mut right_rx) = mpsc::channel(16);
            let (ar, aw) = tokio::io::split(a);
            let (br, bw) = tokio::io::split(b);
            let (lk, rk) = (left.clone(), right.clone());
            let left_flow = ln.flow();
            let right_flow = rn.flow();
            let left_worker = tokio::spawn(async move {
                drive(&lk, ar, aw, left_secure, to_left, 0,
                    &DriveOptions { dead_after: Duration::from_secs(3), ping_every: None }, Some(left_flow)).await
            });
            let right_worker = tokio::spawn(async move {
                drive(&rk, br, bw, right_secure, to_right, 0,
                    &DriveOptions { dead_after: Duration::from_secs(3), ping_every: None }, Some(right_flow)).await
            });
            let mut to_left = Vec::new();
            let mut to_right = Vec::new();
            for i in 0..6u8 {
                let left_frame = Frame::new(crate::wire::STDOUT, 1, vec![i; if i % 2 == 0 { 60_000 } else { 23 }]);
                let right_frame = Frame::new(crate::wire::STDOUT, 2, vec![255 - i; if i % 2 == 0 { 23 } else { 60_000 }]);
                left.push(&left_frame).await.unwrap();
                right.push(&right_frame).await.unwrap();
                to_right.push(left_frame);
                to_left.push(right_frame);
            }
            for (l, r) in to_left.into_iter().zip(to_right) {
                assert_eq!(left_rx.recv().await, Some(l));
                assert_eq!(right_rx.recv().await, Some(r));
            }
            while left.unconfirmed().0 != 0 || right.unconfirmed().0 != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            left.close();
            right.close();
            let l = left_worker.await.unwrap();
            let r = right_worker.await.unwrap();
            assert_ne!(l, End::Protocol);
            assert_ne!(r, End::Protocol);
            assert_eq!(resources.usage().link_bytes, 0);
        };
        tokio::time::timeout(Duration::from_secs(8), exercise).await.unwrap();
    }

    #[tokio::test]
    async fn link_end_to_end_in_memory_classical() {
        exercise_duplex_data_path(crate::crypto_profile::Policy::default()).await;
    }

    #[cfg(feature = "pq-hybrid")]
    #[tokio::test]
    async fn link_end_to_end_in_memory_hybrid() {
        let suite = crate::crypto_profile::HYBRID_X25519_MLKEM768;
        exercise_duplex_data_path(crate::crypto_profile::Policy { minimum: suite, supported: vec![suite] }).await;
    }


    #[tokio::test]
    async fn split_duplex_preserves_vectored_frames_without_holding_a_turn_on_backpressure() {
        use std::{future::Future, task::{Context, Waker}};
        use tokio::io::AsyncReadExt;
        let manager = Arc::new(ResourceManager::new(ResourceLimits {
            network_write_quantum: 4096,
            ..ResourceLimits::default()
        }).unwrap());
        let outbound = manager.try_network_connection(b"first-key", "first",).unwrap();
        let other = manager.try_network_connection(b"other-key", "other",).unwrap();
        let flow = outbound.flow();
        let (stream, mut peer) = tokio::io::duplex(64);
        let (_rd, mut wr) = tokio::io::split(stream);
        assert!(wr.is_write_vectored());
        let ciphertext = vec![0x51; 8200];
        let mut pending = Box::pin(write_network_msg(&mut wr, &ciphertext, Some(&flow), false));
        assert!(pending.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        let other_flow = other.flow();
        let granted = tokio::time::timeout(Duration::from_secs(2), other_flow.turn(true))
            .await.expect("a blocked writer must not retain the dispatch turn").unwrap();
        drop(granted);
        let mut received = vec![0; ciphertext.len() + 2];
        let (sent, read) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(pending, peer.read_exact(&mut received))
        }).await.unwrap();
        sent.unwrap();
        read.unwrap();
        assert_eq!(&received[..2], &8200u16.to_be_bytes());
        assert_eq!(&received[2..], ciphertext.as_slice());
    }

    #[tokio::test]
    async fn network_prefix_and_ciphertext_share_the_same_logical_quanta() {
        use std::{io, pin::Pin, task::{Context, Poll}};
        struct PartialWriter {
            offered: Vec<usize>,
            bytes: Vec<u8>,
            flushed: bool,
            vectored: bool,
            vectored_calls: usize,
            zero_vectored: bool,
        }
        impl AsyncWrite for PartialWriter {
            fn poll_write(
                mut self: Pin<&mut Self>, _cx: &mut Context<'_>, bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.offered.push(bytes.len());
                let n = 3.min(bytes.len());
                self.bytes.extend_from_slice(&bytes[..n]);
                Poll::Ready(Ok(n))
            }
            fn is_write_vectored(&self) -> bool { self.vectored }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>, _cx: &mut Context<'_>, parts: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let offered = parts.iter().map(|p| p.len()).sum::<usize>();
                self.offered.push(offered);
                self.vectored_calls += 1;
                if self.zero_vectored { return Poll::Ready(Ok(0)); }
                // Exercise both a prefix-only partial write and the boundary to data.
                let cap = if self.vectored_calls == 1 { 1 } else { 3 };
                let n = cap.min(offered);
                self.bytes.extend(parts.iter().flat_map(|p| p.iter().copied()).take(n));
                Poll::Ready(Ok(n))
            }
            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushed = true;
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let manager = Arc::new(ResourceManager::new(ResourceLimits {
            network_write_quantum: 4096,
            ..ResourceLimits::default()
        }).unwrap());
        let route = manager.try_network_connection(b"test-key", "test-account").unwrap();
        let data = vec![0x5a; 8200];
        for vectored in [false, true] {
            let mut writer = PartialWriter { offered: Vec::new(), bytes: Vec::new(), flushed: false,
                vectored, vectored_calls: 0, zero_vectored: false };
            write_network_msg(&mut writer, &data, Some(&route.flow()), true).await.unwrap();
            assert_eq!(&writer.bytes[..2], &8200u16.to_be_bytes());
            assert_eq!(&writer.bytes[2..], &data);
            assert!(writer.flushed);
            // The two-byte prefix is included in the first 4096-byte quantum.
            assert_eq!(writer.offered[0], 4096);
            assert_eq!(writer.offered.iter().filter(|&&n| n == 4096).count(), 2);
            assert_eq!(writer.vectored_calls, if vectored { 2 } else { 0 });
        }

        let mut stalled = PartialWriter { offered: Vec::new(), bytes: Vec::new(), flushed: false,
            vectored: true, vectored_calls: 0, zero_vectored: true };
        let error = write_network_msg(&mut stalled, &data, Some(&route.flow()), true).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(stalled.bytes.is_empty());
        assert!(!stalled.flushed);

        for quantum in [1, 2] {
            let manager = Arc::new(ResourceManager::new(ResourceLimits {
                network_write_quantum: quantum,
                ..ResourceLimits::default()
            }).unwrap());
            let route = manager.try_network_connection(b"test-key", "test-account").unwrap();
            let mut writer = PartialWriter { offered: Vec::new(), bytes: Vec::new(), flushed: false,
                vectored: true, vectored_calls: 0, zero_vectored: false };
            write_network_msg(&mut writer, &[7; 4], Some(&route.flow()), false).await.unwrap();
            assert_eq!(writer.bytes, [0, 4, 7, 7, 7, 7]);
            assert_eq!(writer.offered, vec![quantum; 6 / quantum]);
            assert_eq!(writer.vectored_calls, 0);
        }
    }

    #[tokio::test]
    async fn link_admission_counts_the_outer_sequence_envelope() {
        let manager = Arc::new(ResourceManager::default());
        let session = manager.try_session(b"device", "account", 1, 1, 1).unwrap();
        let link = Link::new_budgeted(DEFAULT_WINDOW, session.link_budget());
        // Outer header (5), sequence (8), and inner header (5) all count.
        let max_payload = crate::wire::MAX_FRAME - 18;
        let over = Frame::new(crate::wire::STDOUT, 1, vec![7; max_payload + 1]);
        assert!(over.encode().is_ok(), "the standalone frame format still accepts this size");
        assert!(link.push(&over).await.is_err(), "Link refuses an inner frame that cannot fit its envelope");
        assert_eq!(link.unconfirmed(), (0, 0));
        assert_eq!(manager.usage().link_bytes, 0);

        let frame = Frame::new(crate::wire::STDOUT, 1, vec![7; max_payload]);
        link.push(&frame).await.unwrap();
        let mut cursor = 0;
        let Action::Send(seq, sent, _) = link.next_action(&mut cursor, false) else {
            panic!("expected an admitted frame");
        };
        let mut payload = seq.to_be_bytes().to_vec();
        payload.extend_from_slice(&sent.bytes);
        assert_eq!(env(SEQ, payload).encode().unwrap().len(), crate::wire::MAX_FRAME);
    }

    #[tokio::test]
    async fn replay_reuses_encoded_frame_and_keeps_one_charge_until_last_owner() {
        let resources = Arc::new(ResourceManager::default());
        let session = resources.try_session(b"device", "account", 1, 1, 1).unwrap();
        let link = Link::new_budgeted(DEFAULT_WINDOW, session.link_budget());
        let frame = Frame::new(crate::filewire::FILE_DATA, 9, vec![7; 4096]);
        let encoded = frame.encode().unwrap();
        link.push(&frame).await.unwrap();

        let mut first_cursor = 0;
        let Action::Send(0, original, Priority::Bulk) = link.next_action(&mut first_cursor, false) else {
            panic!("expected original frame");
        };
        let mut replay_cursor = 0;
        let Action::Send(0, replay, Priority::Bulk) = link.next_action(&mut replay_cursor, false) else {
            panic!("expected unacknowledged frame");
        };
        assert_eq!((first_cursor, replay_cursor), (1, 1));
        assert!(Arc::ptr_eq(&original, &replay));
        assert_eq!(replay.bytes, encoded);
        assert_eq!(resources.usage().link_bytes, encoded.len());
        link.on_ack(1).unwrap();
        assert_eq!(link.unconfirmed(), (0, 0));
        drop(original);
        assert_eq!(resources.usage().link_bytes, encoded.len());
        drop(replay);
        assert_eq!(resources.usage().link_bytes, 0);
    }

    #[tokio::test]
    async fn bulk_encoding_reservation_does_not_block_interactive_margin() {
        use std::{future::Future, task::{Context, Waker}};
        let link = Link::new(80);
        // This is the entire bulk allowance: 80 minus the 10-byte interactive reserve.
        let bulk_encoding = {
            let mut s = link.st.lock().unwrap();
            assert!(s.has_room(70, 70, 80));
            s.reserved = 70;
            QueueReservation { link: &link, len: 70 }
        };
        let bulk_frame = Frame::new(crate::filewire::FILE_END, 0, vec![]);
        let mut bulk_waiting = Box::pin(link.push(&bulk_frame));
        assert!(bulk_waiting.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        let interactive = Frame::new(crate::wire::PING, 0, vec![0; 5]);
        tokio::time::timeout(Duration::from_secs(2), link.push(&interactive)).await.unwrap().unwrap();

        // Abandoning the in-flight reservation wakes the next bulk submitter.
        drop(bulk_encoding);
        tokio::time::timeout(Duration::from_secs(2), bulk_waiting).await.unwrap().unwrap();
        let mut cursor = 0;
        assert!(matches!(link.next_action(&mut cursor, false), Action::Send(0, _, Priority::Interactive)));
        assert!(matches!(link.next_action(&mut cursor, false), Action::Send(1, _, Priority::Bulk)));
        assert_eq!(link.unconfirmed(), (2, 15));
    }

    #[test]
    fn in_flight_encoder_occupies_window_and_releases_an_abandoned_reservation() {
        let link = Link::new(5);
        let reservation = {
            let mut s = link.st.lock().unwrap();
            assert!(s.has_room(10, 5, 5));
            s.reserved += 10;
            assert!(!s.has_room(10, 5, 5));
            assert!(!s.has_room(5, 5, 5));
            QueueReservation { link: &link, len: 10 }
        };
        assert_eq!(link.unconfirmed(), (0, 0));
        drop(reservation);
        assert!(link.st.lock().unwrap().has_room(10, 5, 5));
    }

    #[test]
    fn close_during_encoding_refuses_publication_and_reclaims_the_reservation() {
        let link = Link::new(10);
        let reservation = {
            let mut s = link.st.lock().unwrap();
            s.reserved += 10;
            QueueReservation { link: &link, len: 10 }
        };
        link.close();
        let held = HeldFrame {
            data: Arc::new(EncodedFrame { bytes: vec![0; 10], _memory: None }),
            priority: Priority::Interactive,
        };
        assert!(reservation.enqueue(held).is_err());
        assert_eq!(link.unconfirmed(), (0, 0));
        assert_eq!(link.st.lock().unwrap().reserved, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_close_wakes_the_watcher_without_waiting_for_a_tick() {
        let link = Link::new(DEFAULT_WINDOW);
        let watched = link.clone();
        let now = tokio::time::Instant::now();
        let waiter = tokio::spawn(async move { watched.wait_closed().await });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        link.close();
        tokio::time::timeout(Duration::from_millis(1), waiter).await.unwrap().unwrap();
        assert_eq!(tokio::time::Instant::now(), now);
        link.wait_closed().await;
        assert_eq!(tokio::time::Instant::now(), now);
    }

    #[tokio::test]
    async fn frame_charge_follows_the_last_buffer_owner() {
        let resources = Arc::new(ResourceManager::new(ResourceLimits::default()).unwrap());
        let session = resources.try_session(b"device", "account", 1, 1, 1).unwrap();
        let link = Link::new_budgeted(DEFAULT_WINDOW, session.link_budget());
        let frame = Frame::new(crate::filewire::FILE_DATA, 0, vec![7; 4096]);
        let encoded = frame.encode().unwrap().len();

        link.push(&frame).await.unwrap();
        let mut cursor = 0;
        let Action::Send(0, sending, Priority::Bulk) = link.next_action(&mut cursor, false) else { panic!("expected active frame") };
        link.on_ack(1).unwrap();
        assert_eq!(link.unconfirmed(), (0, 0));
        assert_eq!(resources.usage().link_bytes, encoded, "writer still owns an encoded buffer");
        drop(sending);
        assert_eq!(resources.usage().link_bytes, 0);

        link.push(&frame).await.unwrap();
        let Action::Send(1, sending, Priority::Bulk) = link.next_action(&mut cursor, false) else { panic!("expected second frame") };
        link.close();
        assert_eq!(link.unconfirmed(), (0, 0));
        assert_eq!(resources.usage().link_bytes, encoded, "closing the queue must not orphan the writer's charge");
        drop(sending);
        assert_eq!(resources.usage().link_bytes, 0);
    }

    #[tokio::test]
    async fn acknowledged_and_closed_frames_release_their_exact_link_charge() {
        let resources = Arc::new(ResourceManager::new(ResourceLimits::default()).unwrap());
        let session = resources.try_session(b"device", "account", 1, 1, 1).unwrap();
        let link = Link::new_budgeted(DEFAULT_WINDOW, session.link_budget());
        let frame = Frame::new(crate::filewire::FILE_DATA, 0, vec![7; 4096]);
        let encoded = frame.encode().unwrap().len();

        link.push(&frame).await.unwrap();
        let mut cursor = 0;
        assert!(matches!(link.next_action(&mut cursor, false), Action::Send(0, _, Priority::Bulk)));
        assert_eq!(resources.usage().link_bytes, encoded);
        link.on_ack(1).unwrap();
        assert_eq!(resources.usage().link_bytes, 0, "an authoritative ACK releases the retained frame");

        link.push(&frame).await.unwrap();
        assert_eq!(resources.usage().link_bytes, encoded);
        link.close();
        assert_eq!(resources.usage().link_bytes, 0, "session teardown releases pending frames even without an ACK");
    }

    #[tokio::test]
    async fn file_completion_follows_unsent_bulk_payload() {
        let link = Link::new(DEFAULT_WINDOW);
        link.push(&Frame::new(crate::filewire::FILE_DATA, 0, vec![7; 4096])).await.unwrap();
        link.push(&Frame::new(crate::filewire::FILE_END, 0, vec![0; 8])).await.unwrap();
        let mut cursor = 0;
        let Action::Send(0, first, Priority::Bulk) = link.next_action(&mut cursor, false) else { panic!("file data must precede completion") };
        assert_eq!(Frame::decode(&first.bytes).unwrap().kind, crate::filewire::FILE_DATA);
        let Action::Send(1, second, Priority::Bulk) = link.next_action(&mut cursor, false) else { panic!("completion must follow the payload") };
        assert_eq!(Frame::decode(&second.bytes).unwrap().kind, crate::filewire::FILE_END);
    }
}
