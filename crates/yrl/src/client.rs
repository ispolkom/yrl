//! The client side: connect directly to host:port with the server's known public key.
use crate::filewire::{self as fw, GetReq, PutReq};
use crate::crypto_profile::{Context as CryptoContext, Policy as CryptoPolicy, ProfileId, ProfileStore, CLASSICAL_V1};
use crate::key_types::KeyPair;
use crate::link;
use crate::session::{client_handshake_context, read_msg, write_msg, Secure, REKEY_EVERY};
use crate::wire::{self, split_id, with_id, Frame};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
#[cfg(feature = "opaque-rfc9807")]
use zeroize::Zeroize;

/// a connection of either kind: TCP, or the reliable stream over UDP (src/udp.rs)
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;
type OwnedReadHalf = ReadHalf<BoxIo>;
type OwnedWriteHalf = WriteHalf<BoxIo>;
use tokio::sync::{mpsc, Mutex};

/// A local high-water mark failure is terminal for this connection attempt.
/// Retrying routes must not replace its cause with a network timeout.
#[derive(Debug)]
pub(crate) struct LocalProfileStoreFailure(anyhow::Error);

impl std::fmt::Display for LocalProfileStoreFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "local crypto profile store: {}", self.0)
    }
}

impl std::error::Error for LocalProfileStoreFailure {}

fn open_profile_store(path: &std::path::Path) -> Result<ProfileStore> {
    ProfileStore::open(path).map_err(|e| LocalProfileStoreFailure(e).into())
}

/// A byte-stream route below Noise and the resumable session layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Relay,
}

/// Bounded connection-manager counters. No addresses, keys, or account names are retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionDiagnostics {
    pub current: Option<Transport>,
    pub last_rtt: Option<Duration>,
    pub attempts_udp: u64,
    pub attempts_tcp: u64,
    pub attempts_relay: u64,
    pub failures: u64,
    pub disconnects: u64,
    pub resumes: u64,
    pub switches: u64,
    pub last_end: Option<String>,
}

#[derive(Clone, Debug)]
struct Route {
    transport: Transport,
    address: String,
}

impl ConnectionDiagnostics {
    fn attempted(&mut self, transport: Transport) {
        match transport {
            Transport::Udp => self.attempts_udp += 1,
            Transport::Tcp => self.attempts_tcp += 1,
            Transport::Relay => self.attempts_relay += 1,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
    /// (code, text) if the server answered with an error
    pub error: Option<(u16, String)>,
}

/// How the client behaves when the network under it breaks.
#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// Pinned Executor static public key. When present, the Gatekeeper connection is used only as
    /// an opaque carrier and a second Noise IK handshake is established end to end.
    pub executor_public: Option<Vec<u8>>,
    pub rekey_every: u64,
    /// a probe goes out when nothing was sent for this long
    pub ping_every: Duration,
    /// nothing heard for this long: the connection is dead, reconnect
    pub dead_after: Duration,
    pub retry_min: Duration,
    pub retry_max: Duration,
    /// if the session cannot be resumed for this long it is considered lost
    pub give_up_after: Duration,
    pub window: usize,
    /// total time allowed to establish the initial session over all configured routes
    pub connect_timeout: Duration,
    /// maximum time for one route attempt, including Noise and RESUME
    pub route_timeout: Duration,
    /// optional TCP relay route; direct routes remain available and are preferred
    pub relay: Option<String>,
    /// before every direct connection (and every reconnection) send the one datagram that asks the machine's firewall to let this address in
    pub knock: Option<Knock>,
    /// host:port of the server's UDP data port: the session then runs over the reliable UDP stream, and TCP is only the fallback when this is not answered
    pub udp: Option<String>,
    /// Persistent per-peer profile high-water marks. Production clients should set this.
    pub crypto_profile_store: Option<std::path::PathBuf>,
    pub minimum_crypto_profile: ProfileId,
}

#[derive(Clone, Debug)]
pub struct Knock {
    /// host:port of the SPA datagram port (UDP)
    pub udp: String,
    /// how long to wait after the datagram before trying to connect (it gets no answer)
    pub settle: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            executor_public: None,
            rekey_every: REKEY_EVERY,
            ping_every: Duration::from_secs(10),
            dead_after: Duration::from_secs(30),
            retry_min: Duration::from_millis(100),
            retry_max: Duration::from_secs(3),
            give_up_after: Duration::from_secs(900),
            window: link::DEFAULT_WINDOW,
            connect_timeout: Duration::from_secs(10),
            route_timeout: Duration::from_secs(3),
            relay: None,
            knock: None,
            udp: None,
            crypto_profile_store: None,
            minimum_crypto_profile: CLASSICAL_V1,
        }
    }
}

fn configured_routes(addr: &str, opts: &ClientOptions) -> Vec<Route> {
    let mut routes = Vec::with_capacity(3);
    if let Some(udp) = &opts.udp {
        routes.push(Route { transport: Transport::Udp, address: udp.clone() });
    }
    if !addr.is_empty() {
        routes.push(Route { transport: Transport::Tcp, address: addr.to_string() });
    }
    if let Some(relay) = &opts.relay {
        routes.push(Route { transport: Transport::Relay, address: relay.clone() });
    }
    routes
}

/// Opens one configured byte-stream route. Noise authentication is deliberately performed by the caller on every route.
async fn open_stream(route: &Route, me: &KeyPair, server_public: &[u8], opts: &ClientOptions) -> Result<BoxIo> {
    match route.transport {
        Transport::Udp => {
            if let Some(k) = &opts.knock {
                knock(k, me, server_public, crate::spa_wire::SERVICE_WORK).await?;
            }
            let sa = tokio::net::lookup_host(route.address.as_str()).await?.next().ok_or_else(|| anyhow::anyhow!("no such address"))?;
            Ok(Box::new(crate::udp::connect(sa).await?))
        }
        Transport::Tcp => {
            if let Some(k) = &opts.knock {
                knock(k, me, server_public, crate::spa_wire::SERVICE_WORK).await?;
            }
            Ok(Box::new(TcpStream::connect(&route.address).await?))
        }
        Transport::Relay => {
            use tokio::io::AsyncWriteExt;
            let mut s = TcpStream::connect(&route.address).await?;
            s.write_all(&crate::relay::header(crate::relay::ROLE_CLIENT, &crate::relay::rendezvous_id(server_public))).await?;
            Ok(Box::new(s))
        }
    }
}

async fn open_authenticated_stream(route: &Route, me: &KeyPair, gate_public: &[u8], opts: &ClientOptions) -> Result<(BoxIo, Secure)> {
    let mut outer = open_stream(route, me, gate_public, opts).await?;
    let gate_sec = Arc::new(profiled_handshake(&mut outer, me, gate_public, opts, CryptoContext::Gatekeeper).await?);
    let Some(executor_public) = opts.executor_public.as_deref() else {
        return Ok((outer, Arc::try_unwrap(gate_sec).map_err(|_| anyhow::anyhow!("gate handshake state is shared"))?));
    };
    let (mut rd, mut wr) = tokio::io::split(outer);
    let request = gate_sec.seal(&Frame::new(crate::client_transport::IPC_TUNNEL, 0, vec![]))?;
    write_msg(&mut wr, &request).await?;
    let reply = gate_sec.open(&read_msg(&mut rd).await?)?;
    if reply.kind != crate::client_transport::IPC_TUNNEL_OK || !reply.payload.is_empty() {
        bail!("gatekeeper refused the executor tunnel");
    }
    let tunnel = crate::client_transport::secure_tunnel(rd, wr, gate_sec);
    let mut inner: BoxIo = Box::new(tunnel);
    let sec = profiled_handshake(&mut inner, me, executor_public, opts, CryptoContext::Executor).await?;
    Ok((inner, sec))
}

async fn profiled_handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, me: &KeyPair, peer: &[u8], opts: &ClientOptions, context: CryptoContext) -> Result<Secure> {
    let mut policy = CryptoPolicy::for_handshake(context)?;
    policy.minimum = policy.minimum.max(opts.minimum_crypto_profile);
    let mut store = match &opts.crypto_profile_store { Some(path) => Some(open_profile_store(path)?), None => None };
    if let Some(s) = store.as_ref() { policy.minimum = s.minimum(context, peer, policy.minimum); }
    policy.validate()?;
    let secure = client_handshake_context(stream, me, peer, opts.rekey_every, context, policy).await?;
    if let Some(s) = store.as_mut() {
        s.remember(context, peer, secure.profile()).map_err(LocalProfileStoreFailure)?;
    }
    Ok(secure)
}

/// one signed datagram, no answer expected; the address it came from is the one that is let in
async fn knock(k: &Knock, me: &KeyPair, server_public: &[u8], service: u8) -> Result<()> {
    let sock = tokio::net::UdpSocket::bind(if k.udp.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    sock.send_to(&crate::spa_wire::build(me, server_public, service, now), &k.udp).await?;
    tokio::time::sleep(k.settle).await;
    Ok(())
}

struct Pre {
    rd: OwnedReadHalf,
    wr: OwnedWriteHalf,
    sec: Arc<Secure>,
    route: usize,
}

#[derive(Clone)]
struct Ident {
    me: KeyPair,
    server_public: Vec<u8>,
    opts: ClientOptions,
    routes: Vec<Route>,
    diagnostics: Arc<StdMutex<ConnectionDiagnostics>>,
}

pub struct Client {
    link: Arc<link::Link>,
    pub(crate) waiting: Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>,
    pongs: Mutex<mpsc::Receiver<Frame>>,
    pong_tx: mpsc::Sender<Frame>,
    pub(crate) next_id: std::sync::atomic::AtomicU64,
    pre: Mutex<Option<Pre>>,
    ident: Ident,
    running: std::sync::atomic::AtomicBool,
    lost: Arc<std::sync::atomic::AtomicBool>,
    diagnostics: Arc<StdMutex<ConnectionDiagnostics>>,
}

enum Resume {
    Ok(OwnedReadHalf, OwnedWriteHalf, Arc<Secure>, u64),
    Refused,
    Transient,
}

async fn try_resume(id: &Ident, route: usize, sid: &[u8], link: &link::Link, diagnostics: &StdMutex<ConnectionDiagnostics>) -> Resume {
    let o = &id.opts;
    let Some(selected) = id.routes.get(route) else { return Resume::Transient };
    diagnostics.lock().unwrap().attempted(selected.transport);
    let started = std::time::Instant::now();
    let attempt = async {
        let (stream, sec) = open_authenticated_stream(selected, &id.me, &id.server_public, o).await?;
        let sec = Arc::new(sec);
        let (mut rd, mut wr) = tokio::io::split(stream);
        let mut p = sid.to_vec();
        p.extend_from_slice(&link.positions().1.to_be_bytes());
        let m = sec.seal(&Frame::new(link::RESUME, 0, p))?;
        write_msg(&mut wr, &m).await?;
        let msg = read_msg(&mut rd).await?;
        let f = sec.open(&msg)?;
        Ok::<_, anyhow::Error>((rd, wr, sec, f))
    };
    let Ok(Ok((rd, wr, sec, f))) = tokio::time::timeout(o.route_timeout, attempt).await else {
        let mut d = diagnostics.lock().unwrap();
        d.failures += 1;
        return Resume::Transient;
    };
    match f.kind {
        link::RESUMED => match <[u8; 8]>::try_from(f.payload.as_slice()) {
            Ok(b) => {
                let mut d = diagnostics.lock().unwrap();
                d.current = Some(selected.transport);
                d.last_rtt = Some(started.elapsed());
                Resume::Ok(rd, wr, sec, u64::from_be_bytes(b))
            }
            Err(_) => Resume::Transient,
        },
        link::RESUME_REFUSED => Resume::Refused,
        _ => Resume::Transient,
    }
}

/// Cancellation is checked first so a closed local session cannot start
/// another recovery attempt, even if the operation is immediately ready.
async fn while_link_open<T>(link: &link::Link, operation: impl std::future::Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        _ = link.wait_closed() => None,
        result = operation => Some(result),
    }
}

/// keeps the session alive over as many connections as it takes
async fn manage(link: Arc<link::Link>, id: Ident, sid: Vec<u8>, first: Pre, sink: mpsc::Sender<Frame>, lost: Arc<std::sync::atomic::AtomicBool>) {
    let o = id.opts.clone();
    let dopt = link::DriveOptions { dead_after: o.dead_after, ping_every: Some(o.ping_every) };
    let diagnostics = id.diagnostics.clone();
    let first_route = first.route;
    let mut conn = Some((first.rd, first.wr, first.sec, 0u64, first.route));
    let mut last_ok = std::time::Instant::now();
    let mut backoff = o.retry_min;
    let mut next_route = (first_route + 1) % id.routes.len();
    let mut failed_in_cycle = 0usize;
    let mut previous_route = first_route;
    loop {
        if let Some((rd, wr, sec, peer_expected, route)) = conn.take() {
            let end = link::drive(&link, rd, wr, sec, sink.clone(), peer_expected, &dopt, None).await;
            if end == link::End::Closed || link.is_closed() {
                break;
            }
            {
                let mut d = diagnostics.lock().unwrap();
                d.current = None;
                d.disconnects += 1;
                d.last_end = Some(format!("{end:?}"));
            }
            previous_route = route;
            next_route = (route + 1) % id.routes.len();
            last_ok = std::time::Instant::now();
            backoff = o.retry_min;
            failed_in_cycle = 0;
        }
        if last_ok.elapsed() > o.give_up_after {
            lost.store(true, std::sync::atomic::Ordering::SeqCst);
            break;
        }
        if failed_in_cycle >= id.routes.len() {
            let jitter = Duration::from_millis(rand_ms(backoff.as_millis() as u64 / 4 + 1));
            if while_link_open(&link, tokio::time::sleep(backoff + jitter)).await.is_none() {
                break;
            }
            backoff = (backoff * 2).min(o.retry_max);
            failed_in_cycle = 0;
        }
        let route = next_route;
        next_route = (next_route + 1) % id.routes.len();
        let Some(resume) = while_link_open(&link, try_resume(&id, route, &sid, &link, &diagnostics)).await else {
            break;
        };
        match resume {
            Resume::Ok(rd, wr, sec, e) => {
                let mut d = diagnostics.lock().unwrap();
                d.resumes += 1;
                if route != previous_route {
                    d.switches += 1;
                }
                drop(d);
                conn = Some((rd, wr, sec, e, route));
                backoff = o.retry_min;
                failed_in_cycle = 0;
            }
            Resume::Refused => {
                lost.store(true, std::sync::atomic::Ordering::SeqCst); // the server no longer has this session
                break;
            }
            Resume::Transient => failed_in_cycle += 1,
        }
    }
    link.close();
}

fn rand_ms(below: u64) -> u64 {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    OsRng.next_u64() % below.max(1)
}

impl Client {
    pub async fn connect(addr: &str, me: &KeyPair, server_public: &[u8], timeout: Duration) -> Result<Client> {
        Self::connect_opts(addr, me, server_public, ClientOptions { connect_timeout: timeout, ..Default::default() }).await
    }

    pub async fn connect_with(addr: &str, me: &KeyPair, server_public: &[u8], timeout: Duration, rekey_every: u64) -> Result<Client> {
        Self::connect_opts(addr, me, server_public, ClientOptions { connect_timeout: timeout, rekey_every, ..Default::default() }).await
    }

    pub async fn connect_pinned(addr: &str, me: &KeyPair, gate_public: &[u8], executor_public: &[u8], timeout: Duration) -> Result<Client> {
        Self::connect_opts(addr, me, gate_public, ClientOptions { executor_public: Some(executor_public.to_vec()), connect_timeout: timeout, ..Default::default() }).await
    }

    pub async fn connect_pinned_with(addr: &str, me: &KeyPair, gate_public: &[u8], executor_public: &[u8], timeout: Duration, rekey_every: u64) -> Result<Client> {
        Self::connect_opts(addr, me, gate_public, ClientOptions { executor_public: Some(executor_public.to_vec()), connect_timeout: timeout, rekey_every, ..Default::default() }).await
    }

    /// connects and does the key handshake; the session starts with `login`
    pub async fn connect_opts(addr: &str, me: &KeyPair, server_public: &[u8], opts: ClientOptions) -> Result<Client> {
        // Check before SPA or TCP. The per-handshake open below remains necessary
        // because another process may change the floor after this preflight.
        if let Some(path) = &opts.crypto_profile_store {
            let _ = open_profile_store(path)?;
        }
        let routes = configured_routes(addr, &opts);
        if routes.is_empty() {
            bail!("no connection routes configured");
        }
        let diagnostics = Arc::new(StdMutex::new(ConnectionDiagnostics::default()));
        let started = std::time::Instant::now();
        let mut route = 0usize;
        let mut last_error = None;
        let (stream, sec, selected, rtt) = loop {
            let selected = route;
            let spec = &routes[selected];
            diagnostics.lock().unwrap().attempted(spec.transport);
            let attempt_started = std::time::Instant::now();
            let remaining = opts.connect_timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("all connection routes timed out")));
            }
            let attempt = async {
                open_authenticated_stream(spec, me, server_public, &opts).await
            };
            let attempt = tokio::time::timeout(opts.route_timeout.min(remaining), attempt).await;
            match attempt {
                Ok(Ok((stream, sec))) => break (stream, sec, selected, attempt_started.elapsed()),
                Ok(Err(e)) if e.is::<LocalProfileStoreFailure>() => return Err(e),
                Ok(Err(e)) => last_error = Some(e),
                Err(_) => last_error = Some(anyhow::anyhow!("route {:?} timed out", spec.transport)),
            }
            diagnostics.lock().unwrap().failures += 1;
            route = (route + 1) % routes.len();
            if route == 0 {
                let remaining = opts.connect_timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Err(last_error.unwrap());
                }
                tokio::time::sleep(Duration::from_millis(100).min(remaining)).await;
            }
        };
        {
            let mut d = diagnostics.lock().unwrap();
            d.current = Some(routes[selected].transport);
            d.last_rtt = Some(rtt);
        }
        let (rd, wr) = tokio::io::split(stream);
        let (pong_tx, pong_rx) = mpsc::channel(16);
        let ident = Ident {
            me: me.clone(),
            server_public: server_public.to_vec(),
            opts: opts.clone(),
            routes,
            diagnostics: diagnostics.clone(),
        };
        Ok(Client {
            link: link::Link::new(opts.window),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            pongs: Mutex::new(pong_rx),
            pong_tx,
            next_id: std::sync::atomic::AtomicU64::new(random_request_id()),
            pre: Mutex::new(Some(Pre { rd, wr, sec: Arc::new(sec), route: selected })),
            ident,
            running: std::sync::atomic::AtomicBool::new(false),
            lost: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            diagnostics,
        })
    }

    /// how many requests/streams are still waiting for frames (zero when everything finished and was cleaned up)
    pub async fn pending_streams(&self) -> usize {
        self.waiting.lock().await.len()
    }

    /// (next to send, next expected) and (unconfirmed frames, bytes) of this side - for diagnostics
    pub fn link_state(&self) -> String {
        format!("transport={:?} pos={:?} unconfirmed={:?} closed={}", self.connection_diagnostics().current, self.link.positions(), self.link.unconfirmed(), self.link.is_closed())
    }

    /// Current route and bounded recovery counters. The snapshot contains no peer address or identity data.
    pub fn connection_diagnostics(&self) -> ConnectionDiagnostics {
        self.diagnostics.lock().unwrap().clone()
    }

    /// true once the server no longer has the session (it expired, or the link was impossible to restore for too long)
    pub fn session_lost(&self) -> bool {
        self.lost.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) async fn send(&self, f: &Frame) -> Result<()> {
        if !self.running.load(std::sync::atomic::Ordering::SeqCst) {
            bail!("not logged in");
        }
        self.link.push(f).await.map_err(|_| if self.session_lost() { anyhow::Error::new(SessionLost) } else { anyhow::anyhow!("the session is closed") })
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn wait_for_local_close(&self) {
        self.link.wait_closed().await;
    }

    /// Best-effort orderly server close, followed by bounded local link closure.
    /// Returning does not prove that the server received CLOSE.
    pub async fn close(&self) {
        if self.running.load(std::sync::atomic::Ordering::SeqCst) {
            close_active_link(&self.link).await;
        } else {
            self.link.close();
        }
    }

    /// the second factor: after the key is accepted the server wants a login and a password. Returns the rights granted to this session.
    /// From here on the session survives broken connections: the client reconnects and resumes by itself.
    pub async fn login(&self, login: &str, password: &[u8], timeout: Duration) -> Result<Vec<String>> {
        if self.ident.opts.executor_public.is_none() {
            bail!("a pinned Executor public key is required before login");
        }
        let mut guard = self.pre.lock().await;
        let Some(pre) = guard.as_mut() else { bail!("already logged in") };
        let payload = wire::encode_login(login.as_bytes(), password).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut frame = Frame::new(wire::LOGIN, 0, payload);
        let m = pre.sec.seal(&frame);
        zeroize::Zeroize::zeroize(&mut frame.payload);
        write_msg(&mut pre.wr, &m?).await?;
        let mut next = async || -> Result<Frame> {
            let msg = tokio::time::timeout(timeout, read_msg(&mut pre.rd)).await.map_err(|_| anyhow::anyhow!("no answer to the login"))??;
            pre.sec.open(&msg)
        };
        let ok = next().await?;
        if ok.kind != wire::LOGIN_OK {
            bail!("login refused");
        }
        let rights: Vec<String> = String::from_utf8_lossy(&ok.payload).split(',').filter(|s| !s.is_empty()).map(String::from).collect();
        let sess = next().await?;
        if sess.kind != link::SESSION || sess.payload.len() != link::SID_LEN {
            bail!("the server did not open a session");
        }
        let pre = guard.take().unwrap();
        let (sink, mut inbound) = mpsc::channel::<Frame>(256);
        let (waiting, pong_tx, lost, link) = (self.waiting.clone(), self.pong_tx.clone(), self.lost.clone(), self.link.clone());
        tokio::spawn(async move {
            while let Some(f) = inbound.recv().await {
                match f.kind {
                    wire::CLOSE => {
                        lost.store(true, std::sync::atomic::Ordering::SeqCst);
                        link.close();
                        break;
                    }
                    wire::PONG => {
                        let _ = pong_tx.send(f).await;
                    }
                    wire::STDOUT
                    | wire::STDERR
                    | wire::EXIT
                    | wire::ERROR
                    | wire::OP_ACCEPTED
                    | wire::OP_STATUS_RESULT
                    | wire::OPAQUE_REG_RESPONSE
                    | wire::OPAQUE_REG_OK
                    | wire::PTY_OUT
                    | wire::PTY_EXIT
                    | fw::FILE_DATA
                    | fw::FILE_READY
                    | fw::FILE_CREATE_SUPPORT
                    | fw::FILE_CREATE_PROGRESS
                    | fw::FILE_END
                    | crate::fswire::FS_RESP
                    | crate::fswire::FS_DONE
                    | crate::stepup_wire::STEPUP_CHALLENGE
                    | crate::stepup_wire::FIDO_STEPUP_CHALLENGE
                    | crate::stepup_wire::STEPUP_RESULT
                    | crate::tunwire::TUN_READY
                    | crate::tunwire::TUN_DATA
                    | crate::tunwire::TUN_EOF
                    | crate::tunwire::TUN_CLOSE => {
                        if let Ok((id, _)) = split_id(&f.payload) {
                            forward_reply(&waiting, id, f).await;
                        }
                    }
                    _ => {}
                }
            }
            finish_waiters(&waiting, lost.load(std::sync::atomic::Ordering::SeqCst)).await;
        });
        self.running.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(manage(self.link.clone(), self.ident.clone(), sess.payload, pre, sink, self.lost.clone()));
        Ok(rights)
    }

    /// RFC 9807 OPAQUE password authentication. This is an explicit method:
    /// an OPAQUE failure never retries the legacy password frame.
    #[cfg(feature = "opaque-rfc9807")]
    pub async fn login_opaque(&self, login: &str, password: &[u8], timeout: Duration) -> Result<Vec<String>> {
        if self.ident.opts.executor_public.is_none() { bail!("a pinned Executor public key is required before login") }
        let mut guard = self.pre.lock().await;
        let Some(pre) = guard.as_mut() else { bail!("already logged in") };
        let (state, ke1) = crate::opaque_auth::login_start(password)?;
        let payload = wire::encode_opaque_start(login.as_bytes(), &ke1).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut frame = Frame::new(wire::OPAQUE_LOGIN_START, 0, payload);
        let sealed = pre.sec.seal(&frame)?;
        frame.payload.zeroize();
        write_msg(&mut pre.wr, &sealed).await?;
        let msg = tokio::time::timeout(timeout, read_msg(&mut pre.rd)).await.map_err(|_| anyhow::anyhow!("no OPAQUE response"))??;
        let mut response = pre.sec.open(&msg)?;
        if response.kind != wire::OPAQUE_LOGIN_RESPONSE { response.payload.zeroize(); bail!("OPAQUE login refused") }
        let binding = crate::opaque_auth::context(login.as_bytes(), &self.ident.me.public, b"executor", pre.sec.profile(), pre.sec.channel_binding())?;
        let (mut ke3, _session_key) = crate::opaque_auth::login_client_finish(state, password, login.as_bytes(), b"executor", &binding, &response.payload)?;
        response.payload.zeroize();
        let sealed = pre.sec.seal(&Frame::new(wire::OPAQUE_LOGIN_FINISH, 0, ke3.clone()))?;
        ke3.zeroize();
        write_msg(&mut pre.wr, &sealed).await?;
        let mut next = async || -> Result<Frame> {
            let msg = tokio::time::timeout(timeout, read_msg(&mut pre.rd)).await.map_err(|_| anyhow::anyhow!("no answer to OPAQUE login"))??;
            pre.sec.open(&msg)
        };
        let ok = next().await?;
        if ok.kind != wire::LOGIN_OK { bail!("OPAQUE login refused") }
        let rights: Vec<String> = String::from_utf8_lossy(&ok.payload).split(',').filter(|s| !s.is_empty()).map(String::from).collect();
        let sess = next().await?;
        if sess.kind != link::SESSION || sess.payload.len() != link::SID_LEN { bail!("the server did not open a session") }
        let pre = guard.take().unwrap();
        let (sink, mut inbound) = mpsc::channel::<Frame>(256);
        let (waiting, pong_tx, lost, link) = (self.waiting.clone(), self.pong_tx.clone(), self.lost.clone(), self.link.clone());
        tokio::spawn(async move {
            while let Some(f) = inbound.recv().await {
                match f.kind {
                    wire::CLOSE => {
                        lost.store(true, std::sync::atomic::Ordering::SeqCst);
                        link.close();
                        break;
                    }
                    wire::PONG => {
                        let _ = pong_tx.send(f).await;
                    }
                    wire::STDOUT
                    | wire::STDERR
                    | wire::EXIT
                    | wire::ERROR
                    | wire::OP_ACCEPTED
                    | wire::OP_STATUS_RESULT
                    | wire::OPAQUE_REG_RESPONSE
                    | wire::OPAQUE_REG_OK
                    | wire::PTY_OUT
                    | wire::PTY_EXIT
                    | fw::FILE_DATA
                    | fw::FILE_READY
                    | fw::FILE_CREATE_SUPPORT
                    | fw::FILE_CREATE_PROGRESS
                    | fw::FILE_END
                    | crate::fswire::FS_RESP
                    | crate::fswire::FS_DONE
                    | crate::stepup_wire::STEPUP_CHALLENGE
                    | crate::stepup_wire::FIDO_STEPUP_CHALLENGE
                    | crate::stepup_wire::STEPUP_RESULT
                    | crate::tunwire::TUN_READY
                    | crate::tunwire::TUN_DATA
                    | crate::tunwire::TUN_EOF
                    | crate::tunwire::TUN_CLOSE => {
                        if let Ok((id, _)) = split_id(&f.payload) {
                            forward_reply(&waiting, id, f).await;
                        }
                    }
                    _ => {}
                }
            }
            finish_waiters(&waiting, lost.load(std::sync::atomic::Ordering::SeqCst)).await;
        });
        self.running
            .store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(manage(
            self.link.clone(),
            self.ident.clone(),
            sess.payload,
            pre,
            sink,
            self.lost.clone(),
        ));
        Ok(rights)
    }

    #[cfg(feature = "fido2")]
    pub async fn login_fido(
        &self,
        login: &str,
        device_path: &str,
        pin: Option<zeroize::Zeroizing<String>>,
        timeout: Duration,
    ) -> Result<Vec<String>> {
        if self.ident.opts.executor_public.is_none() {
            bail!("a pinned Executor public key is required before login")
        }
        let mut guard = self.pre.lock().await;
        let Some(pre) = guard.as_mut() else {
            bail!("already logged in")
        };
        let payload = crate::fido::encode_login_begin(login.as_bytes())?;
        let sealed = pre
            .sec
            .seal(&Frame::new(wire::FIDO_LOGIN_BEGIN, 0, payload))?;
        write_msg(&mut pre.wr, &sealed).await?;
        let msg = tokio::time::timeout(timeout, read_msg(&mut pre.rd))
            .await
            .map_err(|_| anyhow::anyhow!("no FIDO2 challenge"))??;
        let challenge = pre.sec.open(&msg)?;
        if challenge.kind != wire::FIDO_CHALLENGE {
            bail!("FIDO2 login refused")
        }
        let (_rid, policy, client_data, ids) = crate::fido::decode_challenge(&challenge.payload)?;
        let local = crate::fido::Policy::from_env()?;
        if policy.rp_id != local.rp_id || policy.user_verification != local.user_verification {
            bail!("FIDO2 policy mismatch")
        }
        let path = device_path.to_owned();
        let hw_policy = policy.clone();
        let hw_data = client_data.clone();
        let assertion = tokio::task::spawn_blocking(move || {
            crate::fido::hardware_assert_any(
                &path,
                &hw_policy,
                &ids,
                &hw_data,
                hw_policy.user_verification,
                pin.as_ref(),
            )
        })
        .await??;
        let sealed = pre.sec.seal(&Frame::new(
            wire::FIDO_ASSERTION,
            0,
            crate::fido::encode_assertion(0, &assertion)?,
        ))?;
        write_msg(&mut pre.wr, &sealed).await?;
        let mut next = async || -> Result<Frame> {
            let msg = tokio::time::timeout(timeout, read_msg(&mut pre.rd))
                .await
                .map_err(|_| anyhow::anyhow!("no answer to FIDO2 login"))??;
            pre.sec.open(&msg)
        };
        let ok = next().await?;
        if ok.kind != wire::LOGIN_OK {
            bail!("FIDO2 login refused")
        }
        let rights: Vec<String> = String::from_utf8_lossy(&ok.payload)
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let sess = next().await?;
        if sess.kind != link::SESSION || sess.payload.len() != link::SID_LEN {
            bail!("the server did not open a session")
        }
        let pre = guard.take().unwrap();
        let (sink, mut inbound) = mpsc::channel::<Frame>(256);
        let (waiting, pong_tx, lost, link) = (
            self.waiting.clone(),
            self.pong_tx.clone(),
            self.lost.clone(),
            self.link.clone(),
        );
        tokio::spawn(async move {
            while let Some(f) = inbound.recv().await {
                match f.kind {
                    wire::CLOSE => {
                        lost.store(true, std::sync::atomic::Ordering::SeqCst);
                        link.close();
                        break;
                    }
                    wire::PONG => {
                        let _ = pong_tx.send(f).await;
                    }
                    wire::STDOUT
                    | wire::STDERR
                    | wire::EXIT
                    | wire::ERROR
                    | wire::OP_ACCEPTED
                    | wire::OP_STATUS_RESULT
                    | wire::PTY_OUT
                    | wire::PTY_EXIT
                    | fw::FILE_DATA
                    | fw::FILE_READY
                    | fw::FILE_CREATE_SUPPORT
                    | fw::FILE_CREATE_PROGRESS
                    | fw::FILE_END
                    | crate::fswire::FS_RESP
                    | crate::fswire::FS_DONE
                    | crate::stepup_wire::STEPUP_CHALLENGE
                    | crate::stepup_wire::FIDO_STEPUP_CHALLENGE
                    | crate::stepup_wire::STEPUP_RESULT
                    | crate::tunwire::TUN_READY
                    | crate::tunwire::TUN_DATA
                    | crate::tunwire::TUN_EOF
                    | crate::tunwire::TUN_CLOSE => {
                        if let Ok((id, _)) = split_id(&f.payload) {
                            forward_reply(&waiting, id, f).await;
                        }
                    }
                    _ => {}
                }
            }
            finish_waiters(&waiting, lost.load(std::sync::atomic::Ordering::SeqCst)).await;
        });
        self.running.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::spawn(manage(self.link.clone(), self.ident.clone(), sess.payload, pre, sink, self.lost.clone()));
        Ok(rights)
    }

    /// Upgrade an already authenticated legacy account to OPAQUE. The password
    /// remains on the client; only RFC 9807 registration messages cross Noise.
    #[cfg(feature = "opaque-rfc9807")]
    pub async fn register_opaque(&self, account: &str, password: &[u8], timeout: Duration) -> Result<()> {
        if !self.running.load(std::sync::atomic::Ordering::SeqCst) { bail!("authenticate the account before OPAQUE registration") }
        let id = self.request_id();
        let (tx, mut rx) = mpsc::channel(2);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let (state, request) = crate::opaque_auth::registration_start(password)?;
        self.send(&Frame::new(wire::OPAQUE_REG_START, 0, with_id(id, &request))).await?;
        let response = tokio::time::timeout(timeout, rx.recv()).await.map_err(|_| anyhow::anyhow!("OPAQUE registration timed out"))?.ok_or_else(|| anyhow::anyhow!("session ended"))?;
        if response.kind != wire::OPAQUE_REG_RESPONSE { bail!("OPAQUE registration refused") }
        let (_, bytes) = split_id(&response.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let (mut upload, _export_key) = crate::opaque_auth::registration_finish(state, password, account.as_bytes(), b"executor", bytes)?;
        self.send(&Frame::new(wire::OPAQUE_REG_FINISH, 0, with_id(id, &upload))).await?;
        upload.zeroize();
        let done = tokio::time::timeout(timeout, rx.recv()).await.map_err(|_| anyhow::anyhow!("OPAQUE registration confirmation timed out"))?.ok_or_else(|| anyhow::anyhow!("session ended"))?;
        pending.finish().await;
        if done.kind != wire::OPAQUE_REG_OK { bail!("OPAQUE registration was not committed") }
        Ok(())
    }

    pub async fn ping(&self, payload: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let result = tokio::time::timeout(timeout, async {
            // Serialize the entire request, not just receipt of a pong.
            // Waiting for another caller and Link backpressure share the deadline.
            let mut replies = self.pongs.lock().await;
            self.send(&Frame::new(wire::PING, 0, payload.to_vec())).await?;
            match replies.recv().await {
                Some(frame) => Ok(frame.payload),
                None => bail!("no pong"),
            }
        }).await;
        match result {
            Ok(reply) => reply,
            Err(_) => bail!("no pong"),
        }
    }

    pub fn request_id(&self) -> u64 { self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

    pub async fn exec(&self, argv: &[&[u8]], timeout_ms: u32, wait: Duration) -> Result<ExecResult> {
        let id = self.request_id();
        self.exec_with_id(id, argv, timeout_ms, wait).await
    }

    /// Explicit id lets a caller query this operation after re-authentication. Reusing it never
    /// executes the command again; Executor returns the retained state instead.
    /// A concurrent local waiter for the same ID is refused rather than replaced.
    pub async fn exec_with_id(&self, id: u64, argv: &[&[u8]], timeout_ms: u32, wait: Duration) -> Result<ExecResult> {
        let request = wire::encode_exec_args(id, timeout_ms, argv.iter().copied())
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let (tx, mut rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        self.send(&Frame::new(wire::EXEC_REQ, 0, request)).await?;
        let mut res = ExecResult::default();
        let finished = tokio::time::timeout(wait, async {
            while let Some(f) = rx.recv().await {
                let (_, rest) = split_id(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                match f.kind {
                    wire::OP_ACCEPTED => {}
                    wire::STDOUT => res.stdout.extend_from_slice(rest),
                    wire::STDERR => res.stderr.extend_from_slice(rest),
                    wire::ERROR if rest.len() >= 2 => {
                        let code = u16::from_be_bytes([rest[0], rest[1]]);
                        if code == wire::E_SESSION_LOST { return Err(SessionLost.into()) }
                        res.error = Some((code, String::from_utf8_lossy(&rest[2..]).into_owned()));
                        if matches!(code, 1 | 2 | 5 | wire::E_OPERATION_RECORDED | wire::E_OPERATION_JOURNAL) {
                            if code == 2 { let _ = self.send(&Frame::new(wire::OP_RESULT_ACK, 0, id.to_be_bytes().to_vec())).await; }
                            return Ok::<bool, anyhow::Error>(true);
                        }
                    }
                    wire::EXIT if rest.len() == 4 => {
                        res.code = i32::from_be_bytes(rest.try_into().unwrap());
                        let _ = self.send(&Frame::new(wire::OP_RESULT_ACK, 0, id.to_be_bytes().to_vec())).await;
                        return Ok(true);
                    }
                    _ => {}
                }
            }
            Ok(false)
        })
        .await;
        pending.finish().await;
        match finished {
            Ok(Ok(true)) => Ok(res),
            Ok(Ok(false)) if self.session_lost() => Err(SessionLost.into()),
            Ok(Ok(false)) => bail!("the link closed before the request finished"),
            Ok(Err(e)) => Err(e),
            Err(_) => bail!("timed out waiting for the result"),
        }
    }

    pub async fn operation_status(&self, id: u64, wait: Duration) -> Result<crate::opstatus::Status> {
        let (tx, mut rx) = mpsc::channel(4);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let r = async {
            self.send(&Frame::new(wire::OP_STATUS, 0, id.to_be_bytes().to_vec())).await?;
            match tokio::time::timeout(wait, rx.recv()).await {
                Ok(Some(f)) if f.kind == wire::OP_STATUS_RESULT => {
                    let status = crate::opstatus::decode_status(&f.payload).ok_or_else(|| anyhow::anyhow!("bad operation status"))?;
                    let _ = self.send(&Frame::new(wire::OP_RESULT_ACK, 0, id.to_be_bytes().to_vec())).await;
                    Ok(status)
                }
                Ok(Some(f)) if f.kind == wire::ERROR => Err(server_error(&f)),
                _ if self.session_lost() => Err(SessionLost.into()),
                _ => bail!("no operation status"),
            }
        }.await;
        pending.finish().await;
        r
    }
}

async fn forward_reply(waiting: &Mutex<HashMap<u64, mpsc::Sender<Frame>>>, id: u64, frame: Frame) {
    let sender = waiting.lock().await.get(&id).cloned();
    if let Some(sender) = sender {
        let _ = sender.send(frame).await;
    }
}

async fn finish_waiters(waiting: &Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>, lost: bool) {
    let mut waiting = waiting.lock().await;
    if lost {
        for (id, waiter) in waiting.iter() {
            let mut p = wire::E_SESSION_LOST.to_be_bytes().to_vec(); p.extend_from_slice(b"SESSION_LOST");
            let _ = waiter.try_send(Frame::new(wire::ERROR, 0, with_id(*id, &p)));
        }
    }
    waiting.clear();
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn damaged_profile_floor_reports_local_cause_before_network() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crypto-profiles");
        std::fs::write(&path, "malformed floor record\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::read(&path).unwrap();
        let me = crate::key_types::generate();
        let opts = ClientOptions {
            crypto_profile_store: Some(path.clone()),
            ..Default::default()
        };
        let result = Client::connect_opts("127.0.0.1:0", &me, &me.public, opts).await;
        let error = match result {
            Ok(_) => panic!("damaged floor must prevent connection"),
            Err(error) => error,
        };
        assert!(error.is::<LocalProfileStoreFailure>());
        assert!(error.to_string().contains("local crypto profile store: damaged crypto profile store"), "{error}");
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[tokio::test]
    async fn every_pending_waiter_gets_explicit_session_lost() {
        let waiting = Arc::new(Mutex::new(HashMap::new()));
        let mut receivers = Vec::new();
        for id in [7, 8, 9] {
            let (tx, rx) = mpsc::channel(1);
            waiting.lock().await.insert(id, tx);
            receivers.push((id, rx));
        }
        finish_waiters(&waiting, true).await;
        for (id, mut rx) in receivers {
            let f = rx.recv().await.unwrap();
            let (got, rest) = split_id(&f.payload).unwrap();
            assert_eq!((f.kind, got, u16::from_be_bytes(rest[..2].try_into().unwrap())), (wire::ERROR, id, wire::E_SESSION_LOST));
        }
        assert!(waiting.lock().await.is_empty());
    }
}

fn random_request_id() -> u64 {
    use argon2::password_hash::rand_core::{OsRng, RngCore};
    OsRng.next_u64().max(1)
}

#[allow(dead_code)]
fn _unused(_: &[u8]) -> Vec<u8> {
    with_id(0, &[])
}

#[derive(Debug, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exit(i32),
    Error(u16, String),
    /// the link is gone
    Closed,
    SessionLost,
}

/// an interactive terminal on the server
pub struct Pty<'a> {
    client: &'a Client,
    id: u64,
    rx: mpsc::Receiver<Frame>,
    _pending: PendingReply,
}

impl Client {
    pub async fn pty_open(&self, rows: u16, cols: u16, term: &str) -> Result<Pty<'_>> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let open = wire::encode_pty_open(id, rows, cols, term.as_bytes()).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let (tx, rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        self.send(&Frame::new(wire::PTY_OPEN, 0, open)).await?;
        Ok(Pty { client: self, id, rx, _pending: pending })
    }
}

/// An owned PTY subscription for platform bindings whose lifetime is independent of a UI view.
pub struct OwnedPty {
    client: Arc<Client>,
    id: u64,
    rx: mpsc::Receiver<Frame>,
    pending: PendingReply,
}

impl Client {
    pub async fn pty_open_owned(self: &Arc<Self>, rows: u16, cols: u16, term: &str) -> Result<OwnedPty> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let open = wire::encode_pty_open(id, rows, cols, term.as_bytes()).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let (tx, rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        self.send(&Frame::new(wire::PTY_OPEN, 0, open)).await?;
        Ok(OwnedPty { client: self.clone(), id, rx, pending })
    }
}

impl OwnedPty {
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        for part in data.chunks(32 * 1024) {
            self.client.send(&Frame::new(wire::PTY_IN, 0, with_id(self.id, part))).await?;
        }
        Ok(())
    }
    pub async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        self.client.send(&Frame::new(wire::PTY_RESIZE, 0, wire::encode_resize(self.id, rows, cols))).await
    }
    pub async fn close(&self) -> Result<()> {
        self.pending.remove_now().await;
        self.client.send(&Frame::new(wire::PTY_CLOSE, 0, with_id(self.id, &[]))).await
    }
    pub async fn next(&mut self) -> PtyEvent {
        loop {
            let Some(f) = self.rx.recv().await else { return if self.client.session_lost() { PtyEvent::SessionLost } else { PtyEvent::Closed } };
            let Ok((_, rest)) = split_id(&f.payload) else { continue };
            match f.kind {
                wire::PTY_OUT => return PtyEvent::Output(rest.to_vec()),
                wire::PTY_EXIT if rest.len() == 4 => return PtyEvent::Exit(i32::from_be_bytes(rest.try_into().unwrap())),
                wire::ERROR if rest.len() >= 2 => {
                    let code = u16::from_be_bytes([rest[0], rest[1]]);
                    if code == wire::E_SESSION_LOST { return PtyEvent::SessionLost }
                    return PtyEvent::Error(code, String::from_utf8_lossy(&rest[2..]).into_owned());
                }
                _ => {}
            }
        }
    }
}

impl Pty<'_> {
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        for part in data.chunks(32 * 1024) {
            self.client.send(&Frame::new(wire::PTY_IN, 0, with_id(self.id, part))).await?;
        }
        Ok(())
    }
    pub async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        self.client.send(&Frame::new(wire::PTY_RESIZE, 0, wire::encode_resize(self.id, rows, cols))).await
    }
    pub async fn close(&self) -> Result<()> {
        self.client.send(&Frame::new(wire::PTY_CLOSE, 0, with_id(self.id, &[]))).await
    }
    pub async fn next(&mut self) -> PtyEvent {
        loop {
            let Some(f) = self.rx.recv().await else { return if self.client.session_lost() { PtyEvent::SessionLost } else { PtyEvent::Closed } };
            let Ok((_, rest)) = split_id(&f.payload) else { continue };
            match f.kind {
                wire::PTY_OUT => return PtyEvent::Output(rest.to_vec()),
                wire::PTY_EXIT if rest.len() == 4 => return PtyEvent::Exit(i32::from_be_bytes(rest.try_into().unwrap())),
                wire::ERROR if rest.len() >= 2 => {
                    let code = u16::from_be_bytes([rest[0], rest[1]]);
                    if code == wire::E_SESSION_LOST { return PtyEvent::SessionLost }
                    return PtyEvent::Error(code, String::from_utf8_lossy(&rest[2..]).into_owned());
                }
                _ => {}
            }
        }
    }
    /// reads until `needle` shows up in the output (or the time is over); returns everything read so far
    pub async fn read_until(&mut self, needle: &str, wait: Duration) -> Result<String> {
        read_pty_until(async || self.next().await, needle, wait).await
    }
}

async fn read_pty_until(
    mut next: impl AsyncFnMut() -> PtyEvent,
    needle: &str,
    wait: Duration,
) -> Result<String> {
    let mut got = Vec::new();
    let ascii_needle = needle.is_ascii();
    tokio::time::timeout(wait, async {
        loop {
            match next().await {
                PtyEvent::Output(bytes) => {
                    // Earlier ASCII bytes have already been checked. Keep
                    // only enough overlap for a match straddling this chunk.
                    // Lossy UTF-8 cannot turn a non-ASCII byte into ASCII.
                    let start = if ascii_needle {
                        got.len().saturating_sub(needle.len().saturating_sub(1))
                    } else {
                        0
                    };
                    got.extend_from_slice(&bytes);
                    if String::from_utf8_lossy(&got[start..]).contains(needle) {
                        return Ok(String::from_utf8_lossy(&got).into_owned());
                    }
                }
                PtyEvent::Exit(status) => bail!("terminal exited ({status}) before the expected output"),
                PtyEvent::Error(code, _) => bail!("terminal error ({code}) before the expected output"),
                PtyEvent::Closed => bail!("terminal closed before the expected output"),
                PtyEvent::SessionLost => bail!("terminal session lost before the expected output"),
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("timed out waiting for expected terminal output"))?
}

#[cfg(test)]
mod pty_diagnostic_tests {
    use super::*;

    const OUTPUT: &str = "synthetic terminal output fixture";
    const NEEDLE: &str = "synthetic search input fixture";
    const PEER: &str = "synthetic remote error fixture";

    #[tokio::test]
    async fn pty_search_handles_split_markers_and_preserves_lossy_utf8() {
        let cases = [
            (vec![vec![0xff, b'A', b'B'], b"CD".to_vec()], "ABCD", "�ABCD"),
            (vec![vec![b'a', 0xc3], vec![0xa9]], "é", "aé"),
        ];
        for (pieces, needle, expected) in cases {
            let mut queue = pieces.into_iter().map(PtyEvent::Output);
            let got = read_pty_until(
                async || queue.next().unwrap(), needle, Duration::from_secs(2),
            ).await.unwrap();
            assert_eq!(got, expected);
        }
    }

    #[tokio::test]
    #[ignore = "synthetic PTY marker timing fixture"]
    async fn pty_marker_search_timing() {
        for run in 0..6 {
            let mut chunks = 0;
            let start = std::time::Instant::now();
            let text = read_pty_until(
                async || {
                    chunks += 1;
                    if chunks <= 2048 {
                        PtyEvent::Output(vec![b'a'; 1024])
                    } else {
                        PtyEvent::Output(b"pty-ready".to_vec())
                    }
                },
                "pty-ready",
                Duration::from_secs(8),
            ).await.unwrap();
            assert_eq!(text.len(), 2048 * 1024 + 9);
            assert!(text.ends_with("pty-ready"));
            if run != 0 {
                println!("pty marker run={run} elapsed_ns={}", start.elapsed().as_nanos());
            }
        }
    }

    #[tokio::test]
    async fn pty_failures_do_not_format_stream_search_or_peer_text() {
        for end in [
            PtyEvent::Closed,
            PtyEvent::Exit(7),
            PtyEvent::SessionLost,
            PtyEvent::Error(9, PEER.into()),
        ] {
            let mut queue = [PtyEvent::Output(OUTPUT.as_bytes().to_vec()), end].into_iter();
            let error = read_pty_until(async || queue.next().unwrap(), NEEDLE, Duration::from_secs(1))
                .await.err().expect("expected terminal failure");
            for diagnostic in [format!("{error}"), format!("{error:?}")] {
                assert!(![OUTPUT, NEEDLE, PEER].iter().any(|marker| diagnostic.contains(marker)),
                        "terminal error exposed synthetic test material");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pty_timeout_does_not_format_stream_or_search_text() {
        let mut output = Some(PtyEvent::Output(OUTPUT.as_bytes().to_vec()));
        let error = read_pty_until(async || {
            match output.take() {
                Some(event) => event,
                None => std::future::pending().await,
            }
        }, NEEDLE, Duration::from_millis(100))
            .await.err().expect("expected terminal timeout");
        for diagnostic in [format!("{error}"), format!("{error:?}")] {
            assert!(diagnostic.contains("timed out"));
            assert!(![OUTPUT, NEEDLE].iter().any(|marker| diagnostic.contains(marker)),
                    "terminal timeout exposed synthetic test material");
        }
    }

    #[tokio::test]
    async fn pty_success_preserves_output_across_chunks() {
        let mut queue = [b"before ma".to_vec(), b"tch after".to_vec()].into_iter();
        let output = read_pty_until(async || PtyEvent::Output(queue.next().unwrap()),
                                    "match", Duration::from_secs(1)).await.unwrap();
        assert!(output == "before match after");
    }
}

/// the server refused or failed a request
#[derive(Debug)]
pub struct ServerError(pub u16, pub String);
impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server error {}: {}", self.0, self.1)
    }
}
impl std::error::Error for ServerError {}

#[derive(Debug)]
pub struct SessionLost;
impl std::fmt::Display for SessionLost { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("SESSION_LOST") } }
impl std::error::Error for SessionLost {}

#[derive(Debug, PartialEq, Eq)]
pub struct Transfer {
    /// bytes that went over the link in this run
    pub bytes: u64,
    /// where the transfer continued from (0 = from the start)
    pub resumed_from: u64,
}

/// Bounded transfer control shared with platform frontends. Values are byte counts,
/// not packet callbacks; cancellation sends the existing FILE_ABORT frame.
pub struct TransferControl {
    done: std::sync::atomic::AtomicU64,
    total: std::sync::atomic::AtomicU64,
    cancelled: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
    max_size: Option<u64>,
    upload_receipt_wait: Option<Duration>,
}
impl TransferControl {
    pub fn new(max_size: Option<u64>) -> Self {
        Self { done: 0.into(), total: 0.into(), cancelled: false.into(), notify: tokio::sync::Notify::new(), max_size, upload_receipt_wait: None }
    }
    /// Bounds the wait for durable publication after a create-only upload is
    /// fully acknowledged. Earlier I/O keeps its original timeout.
    pub fn with_upload_receipt_wait(mut self, wait: Duration) -> Self {
        self.upload_receipt_wait = Some(wait);
        self
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    pub fn cancelled(&self) -> bool { self.cancelled.load(std::sync::atomic::Ordering::SeqCst) }
    async fn wait_cancelled(&self) {
        loop {
            let notification = self.notify.notified();
            tokio::pin!(notification);
            notification.as_mut().enable();
            if self.cancelled() { return; }
            notification.await;
        }
    }
    pub fn snapshot(&self) -> (u64, u64) {
        (self.done.load(std::sync::atomic::Ordering::SeqCst), self.total.load(std::sync::atomic::Ordering::SeqCst))
    }
    fn set(&self, done: u64, total: u64) {
        self.total.store(total, std::sync::atomic::Ordering::SeqCst);
        self.done.store(done, std::sync::atomic::Ordering::SeqCst);
    }
    fn advance(&self, bytes: u64) { self.done.fetch_add(bytes, std::sync::atomic::Ordering::SeqCst); }
}

#[cfg(test)]
mod controlled_download_cancel_tests {
    use super::*;
    #[tokio::test]
    async fn cancellation_is_visible_before_or_during_wait() {
        let c = TransferControl::new(Some(1024));
        c.cancel();
        tokio::time::timeout(Duration::from_secs(1), c.wait_cancelled()).await.unwrap();
        let c = Arc::new(TransferControl::new(Some(1024)));
        let wait = c.clone();
        let listener = tokio::spawn(async move { wait.wait_cancelled().await });
        tokio::task::yield_now().await;
        c.cancel();
        tokio::time::timeout(Duration::from_secs(1), listener).await.unwrap().unwrap();
    }
}

async fn transfer_recv(rx: &mut mpsc::Receiver<Frame>, control: Option<&TransferControl>, wait: Duration) -> Option<Frame> {
    if let Some(c) = control {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if c.cancelled() { return None }
            tokio::select! {
                frame = rx.recv() => return frame,
                _ = tokio::time::sleep_until(deadline) => return None,
                _ = c.notify.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            }
        }
    } else {
        tokio::time::timeout(wait, rx.recv()).await.ok().flatten()
    }
}

fn server_error(f: &Frame) -> anyhow::Error {
    match split_id(&f.payload) {
        Ok((_, rest)) if rest.len() >= 2 && u16::from_be_bytes([rest[0], rest[1]]) == wire::E_SESSION_LOST => SessionLost.into(),
        Ok((_, rest)) if rest.len() >= 2 => ServerError(u16::from_be_bytes([rest[0], rest[1]]), String::from_utf8_lossy(&rest[2..]).into_owned()).into(),
        _ => anyhow::anyhow!("malformed error from the server"),
    }
}

fn hash_file(path: &std::path::Path) -> std::io::Result<(u64, [u8; 32])> {
    hash_reader(std::fs::File::open(path)?, None)
}
fn hash_reader(mut f: impl std::io::Read, max: Option<u64>) -> std::io::Result<(u64, [u8; 32])> {
    let (mut h, mut buf, mut n) = (blake3::Hasher::new(), vec![0u8; 1 << 20], 0u64);
    loop {
        let k = match f.read(&mut buf) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if k == 0 {
            return Ok((n, *h.finalize().as_bytes()));
        }
        n += k as u64;
        if max.is_some_and(|max| n > max) {
            return Err(std::io::Error::other("upload source exceeds local limit"));
        }
        h.update(&buf[..k]);
    }
}

fn part_path(p: &std::path::Path) -> std::path::PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".yrl-part");
    s.into()
}

const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Best-effort wire CLOSE; bound both queue admission and draining. Transport
/// confirmation is not proof of server-side resource deletion.
async fn close_active_link(link: &link::Link) {
    if !link.is_closed() {
        let _ = tokio::time::timeout(CLOSE_GRACE, async {
            if link.push(&Frame::new(wire::CLOSE, 0, vec![])).await.is_ok() {
                for _ in 0..50 {
                    if link.unconfirmed().0 == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }).await;
        link.close();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.running.load(std::sync::atomic::Ordering::SeqCst) && !self.link.is_closed() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let link = self.link.clone();
                runtime.spawn(async move { close_active_link(&link).await });
            } else {
                // There is no runtime on this thread to drive a wire close.
                self.link.close();
            }
        }
    }
}

#[cfg(test)]
mod close_budget_tests {
    use super::*;

    #[tokio::test]
    async fn recovery_work_does_not_start_on_closed_link() {
        let link = link::Link::new(100);
        assert_eq!(while_link_open(&link, async { 7 }).await, Some(7));
        link.close();
        assert_eq!(while_link_open::<u8>(&link, async { panic!("closed operation polled") }).await, None);
    }

    #[tokio::test]
    async fn local_close_wakes_pending_recovery_work() {
        let link = link::Link::new(100);
        let close = link.clone();
        let (entered, observed) = tokio::sync::oneshot::channel();
        let pending = tokio::spawn(async move {
            while_link_open(&link, async {
                let _ = entered.send(());
                std::future::pending::<()>().await;
            }).await
        });
        tokio::time::timeout(Duration::from_secs(2), observed).await.unwrap().unwrap();
        close.close();
        assert_eq!(tokio::time::timeout(Duration::from_secs(2), pending).await.unwrap().unwrap(), None);
    }


    #[tokio::test(start_paused = true)]
    async fn local_close_is_bounded_even_if_existing_output_cannot_drain() {
        let link = link::Link::new(8);
        link.push(&Frame::new(wire::PTY_IN, 1, vec![1, 2, 3])).await.unwrap();
        assert_eq!(link.unconfirmed(), (1, 8));
        let before = tokio::time::Instant::now();
        tokio::time::timeout(CLOSE_GRACE + Duration::from_secs(1), close_active_link(&link))
            .await.expect("client close must not wait indefinitely for queued output");
        assert!(before.elapsed() <= CLOSE_GRACE + Duration::from_millis(10));
        assert!(link.is_closed());
        assert_eq!(link.unconfirmed(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn no_peer_confirmation_still_releases_local_queue() {
        let link = link::Link::new(100);
        let before = tokio::time::Instant::now();
        tokio::time::timeout(CLOSE_GRACE + Duration::from_secs(1), close_active_link(&link))
            .await.expect("client close must return without peer confirmation");
        assert!(before.elapsed() <= CLOSE_GRACE + Duration::from_millis(10));
        assert!(link.is_closed());
        assert_eq!(link.unconfirmed(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn closing_an_already_closed_link_does_not_wait() {
        let link = link::Link::new(100);
        link.close();
        let before = tokio::time::Instant::now();
        close_active_link(&link).await;
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert!(link.is_closed());
    }
}

enum UploadSource<'a> {
    Path(&'a std::path::Path),
    Opened(std::fs::File),
}

impl Client {
    /// Discover the exact create-only contract on this authenticated session.
    pub async fn supports_create_only(&self, wait: Duration) -> bool {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(1);
        let Ok(pending) = PendingReply::register(&self.waiting, id, tx).await else { return false };
        let request = Frame::new(fw::FILE_CREATE_SUPPORT, 0, with_id(id, &[]));
        let answer = async {
            self.send(&request).await.ok()?;
            rx.recv().await
        };
        let result = matches!(tokio::time::timeout(wait, answer).await,
            Ok(Some(f)) if f.kind == fw::FILE_CREATE_SUPPORT && f.payload == with_id(id, fw::CREATE_CONTRACT));
        pending.finish().await;
        result
    }

    /// Requires the distinct no-replace request; old peers cannot interpret it
    /// as a legacy upload. Callers must discover support on the same session.
    pub async fn put_file_create_controlled(&self, local: &std::path::Path, remote: &[u8],
        wait: Duration, control: &TransferControl) -> Result<Transfer> {
        if control.cancelled() { bail!("transfer cancelled") }
        let path = local.to_owned();
        let limit = control.max_size;
        let (file, size, hash) = tokio::task::spawn_blocking(move || {
            let mut options = std::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            let file = options.open(&path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || limit.is_some_and(|max| metadata.len() > max) {
                bail!("upload source is not an allowed regular file");
            }
            let (size, hash) = hash_reader(&file, limit)?;
            Ok::<_, anyhow::Error>((file, size, hash))
        }).await??;
        if control.cancelled() { bail!("transfer cancelled") }
        self.put_file_claiming_controlled(UploadSource::Opened(file), remote, 0o600, size, hash,
            wait, Some(control), fw::FILE_CREATE).await
    }

    /// uploads a file; continues where the server's partial copy ends; the file appears on the server only after its hash matched
    pub async fn put_file(&self, local: &std::path::Path, remote: &[u8], mode: u16, wait: Duration) -> Result<Transfer> {
        let l = local.to_owned();
        let (size, hash) = tokio::task::spawn_blocking(move || hash_file(&l)).await??;
        self.put_file_claiming_controlled(UploadSource::Path(local), remote, mode, size, hash, wait, None, fw::FILE_PUT).await
    }

    pub async fn put_file_controlled(&self, local: &std::path::Path, remote: &[u8], mode: u16, wait: Duration, control: &TransferControl) -> Result<Transfer> {
        if control.cancelled() { bail!("transfer cancelled") }
        let l = local.to_owned();
        let (size, hash) = tokio::task::spawn_blocking(move || hash_file(&l)).await??;
        if control.cancelled() { bail!("transfer cancelled") }
        if control.max_size.is_some_and(|max| size > max) { bail!("transfer exceeds local limit") }
        self.put_file_claiming_controlled(UploadSource::Path(local), remote, mode, size, hash, wait, Some(control), fw::FILE_PUT).await
    }

    /// the same with the size and hash given by the caller (tests lie here on purpose)
    pub async fn put_file_claiming(&self, local: &std::path::Path, remote: &[u8], mode: u16, size: u64, hash: [u8; 32], wait: Duration) -> Result<Transfer> {
        self.put_file_claiming_controlled(UploadSource::Path(local), remote, mode, size, hash, wait, None, fw::FILE_PUT).await
    }

    async fn put_file_claiming_controlled(&self, source: UploadSource<'_>, remote: &[u8], mode: u16, size: u64, hash: [u8; 32], wait: Duration, control: Option<&TransferControl>, request_kind: u8) -> Result<Transfer> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let send = |frame: Frame| async move {
            if let Some(control) = control.filter(|_| request_kind == fw::FILE_CREATE) {
                tokio::select! {
                    biased;
                    _ = control.wait_cancelled() => bail!("transfer cancelled"),
                    result = tokio::time::timeout(wait, self.send(&frame)) => result??,
                }
                Ok(())
            } else {
                self.send(&frame).await
            }
        };
        let abort = || async {
            let frame = Frame::new(fw::FILE_ABORT, 0, with_id(id, &[]));
            let _ = tokio::time::timeout(Duration::from_secs(1), self.send(&frame)).await;
        };
        let r = async {
            let req = PutReq { id, mode, size, hash, path: remote.to_vec() }.encode().map_err(|e| anyhow::anyhow!("{e:?}"))?;
            send(Frame::new(request_kind, 0, req)).await?;
            let offset = match transfer_recv(&mut rx, control, wait).await {
                Some(f) if f.kind == fw::FILE_READY => split_id(&f.payload).ok().and_then(|(_, r)| r.try_into().ok()).map(u64::from_be_bytes).ok_or_else(|| anyhow::anyhow!("bad READY"))?,
                Some(f) if f.kind == wire::ERROR => return Err(server_error(&f)),
                _ if self.session_lost() => return Err(SessionLost.into()),
                _ if control.is_some_and(|c| c.cancelled()) => { if request_kind == fw::FILE_PUT { abort().await; } bail!("transfer cancelled") },
                _ => bail!("no answer to the upload request"),
            };
            if offset > size { bail!("bad upload offset"); }
            if let Some(c) = control { c.set(offset, size); }
            let mut file = match source {
                UploadSource::Path(path) => tokio::fs::File::open(path).await?,
                UploadSource::Opened(file) => tokio::fs::File::from_std(file),
            };
            file.seek(std::io::SeekFrom::Start(offset)).await?;
            let (mut buf, mut sent, mut acknowledged) = (vec![0u8; fw::CHUNK], 0u64, offset);
            let observe = |frame: Frame, sent: u64, acknowledged: &mut u64| -> Result<()> {
                if frame.kind == wire::ERROR { return Err(server_error(&frame)); }
                if request_kind == fw::FILE_CREATE && frame.kind == fw::FILE_CREATE_PROGRESS {
                    let count = split_id(&frame.payload).ok()
                        .and_then(|(rid, body)| (rid == id).then_some(body))
                        .and_then(|body| body.try_into().ok())
                        .map(u64::from_be_bytes)
                        .ok_or_else(|| anyhow::anyhow!("invalid upload progress"))?;
                    if count < *acknowledged || count > offset + sent {
                        bail!("invalid upload progress");
                    }
                    *acknowledged = count;
                    if let Some(control) = control { control.set(count, size); }
                }
                Ok(())
            };
            loop {
                if control.is_some_and(|c| c.cancelled()) {
                    if request_kind == fw::FILE_PUT { abort().await; }
                    bail!("transfer cancelled")
                }
                while let Ok(f) = rx.try_recv() {
                    observe(f, sent, &mut acknowledged)?;
                }
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if request_kind == fw::FILE_CREATE && sent + n as u64 > size - offset {
                    abort().await;
                    bail!("upload source changed size");
                }
                send(Frame::new(fw::FILE_DATA, 0, with_id(id, &buf[..n]))).await?;
                sent += n as u64;
                if request_kind == fw::FILE_PUT {
                    if let Some(c) = control { c.advance(n as u64); }
                }
            }
            send(Frame::new(fw::FILE_END, 0, with_id(id, &[]))).await?;
            let mut receipt_deadline = None;
            loop {
                let mut reply_wait = wait;
                if request_kind == fw::FILE_CREATE && acknowledged == size {
                    if let Some(budget) = control.and_then(|c| c.upload_receipt_wait) {
                        let deadline = *receipt_deadline.get_or_insert_with(|| tokio::time::Instant::now() + budget);
                        reply_wait = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if reply_wait.is_zero() {
                            bail!("no confirmation of the upload");
                        }
                    }
                }
                match transfer_recv(&mut rx, control, reply_wait).await {
                    Some(f) if f.kind == fw::FILE_END => {
                        if f.payload != with_id(id, &[]) || sent != size - offset
                            || (request_kind == fw::FILE_CREATE && acknowledged != size)
                        {
                            bail!("invalid upload receipt");
                        }
                        return Ok(Transfer { bytes: sent, resumed_from: offset });
                    }
                    Some(f) => observe(f, sent, &mut acknowledged)?,
                    _ if self.session_lost() => return Err(SessionLost.into()),
                    _ if control.is_some_and(|c| c.cancelled()) => { if request_kind == fw::FILE_PUT { abort().await; } bail!("transfer cancelled") },
                    _ => bail!("no confirmation of the upload"),
                }
            }
        }
        .await;
        if request_kind == fw::FILE_CREATE && r.is_err() && control.is_some_and(|c| c.cancelled()) {
            abort().await;
        }
        pending.finish().await;
        r
    }

    /// downloads a file into `<local>.yrl-part`, continues a partial copy, checks the whole file against the server's hash, then renames
    pub async fn get_file(&self, remote: &[u8], local: &std::path::Path, wait: Duration) -> Result<Transfer> {
        self.get_file_controlled_inner(remote, local, wait, None).await
    }

    pub async fn get_file_controlled(&self, remote: &[u8], local: &std::path::Path, wait: Duration, control: &TransferControl) -> Result<Transfer> {
        self.get_file_controlled_inner(remote, local, wait, Some(control)).await
    }

    async fn get_file_controlled_inner(&self, remote: &[u8], local: &std::path::Path, wait: Duration, control: Option<&TransferControl>) -> Result<Transfer> {
        let part = part_path(local);
        match self.get_once(remote, local, &part, wait, control).await {
            Err(e) if e.downcast_ref::<ServerError>().is_some_and(|s| s.0 == fw::E_OFFSET) => {
                let _ = std::fs::remove_file(&part); // the partial copy is longer than the file now: start over
                self.get_once(remote, local, &part, wait, control).await
            }
            r => r,
        }
    }

    async fn get_once(&self, remote: &[u8], local: &std::path::Path, part: &std::path::Path, wait: Duration, control: Option<&TransferControl>) -> Result<Transfer> {
        use tokio::io::{AsyncSeekExt, AsyncWriteExt};
        let have = std::fs::metadata(part).map(|m| if m.is_file() { m.len() } else { 0 }).unwrap_or(0);
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let r = async {
            let req = GetReq { id, offset: have, path: remote.to_vec() }.encode().map_err(|e| anyhow::anyhow!("{e:?}"))?;
            let request = Frame::new(fw::FILE_GET, 0, req);
            if let Some(c) = control {
                tokio::select! {
                    biased;
                    _ = c.wait_cancelled() => bail!("transfer cancelled"),
                    sent = tokio::time::timeout(wait, self.send(&request)) => sent??,
                }
            } else {
                self.send(&request).await?;
            }
            let size = match transfer_recv(&mut rx, control, wait).await {
                Some(f) if f.kind == fw::FILE_READY => split_id(&f.payload).ok().and_then(|(_, r)| r.try_into().ok()).map(u64::from_be_bytes).ok_or_else(|| anyhow::anyhow!("bad READY"))?,
                Some(f) if f.kind == wire::ERROR => return Err(server_error(&f)),
                _ if self.session_lost() => return Err(SessionLost.into()),
                _ if control.is_some_and(|c| c.cancelled()) => bail!("transfer cancelled"),
                _ => bail!("no answer to the download request"),
            };
            if control.is_some_and(|c| c.max_size.is_some_and(|max| size > max)) {
                bail!("download exceeds local limit")
            }
            if let Some(c) = control { c.set(have, size); }
            let mut file = tokio::fs::OpenOptions::new().create(true).write(true).truncate(false).open(part).await?;
            file.set_len(have).await?;
            file.seek(std::io::SeekFrom::Start(have)).await?;
            let mut got = 0u64;
            let want_hash: [u8; 32] = loop {
                match transfer_recv(&mut rx, control, wait).await {
                    Some(f) if f.kind == fw::FILE_DATA => {
                        let (_, d) = split_id(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                        got += d.len() as u64;
                        if have + got > size {
                            bail!("the server sent more than the file");
                        }
                        file.write_all(d).await?;
                        if let Some(c) = control { c.advance(d.len() as u64); }
                    }
                    Some(f) if f.kind == fw::FILE_END => break split_id(&f.payload).ok().and_then(|(_, r)| r.try_into().ok()).ok_or_else(|| anyhow::anyhow!("bad END"))?,
                    Some(f) if f.kind == wire::ERROR => return Err(server_error(&f)),
                    _ if self.session_lost() => return Err(SessionLost.into()),
                    _ if control.is_some_and(|c| c.cancelled()) => bail!("transfer cancelled"),
                    _ => bail!("the download stopped"),
                }
            };
            file.flush().await?;
            file.sync_data().await?;
            drop(file);
            if have + got != size {
                bail!("the file is incomplete: {} of {size} bytes", have + got);
            }
            if control.is_some_and(|c| c.cancelled()) { bail!("transfer cancelled"); }
            let p = part.to_owned();
            let (n, h) = tokio::task::spawn_blocking(move || hash_file(&p)).await??;
            if n != size || h != want_hash {
                let _ = std::fs::remove_file(part); // a bad partial copy is never kept: the next try starts clean
                bail!("the downloaded file does not match its hash; discarded");
            }
            if control.is_some_and(|c| c.cancelled()) { bail!("transfer cancelled"); }
            std::fs::rename(part, local)?;
            Ok(Transfer { bytes: got, resumed_from: have })
        }
        .await;
        if r.is_err() && control.is_some() {
            let abort = Frame::new(fw::FILE_ABORT, 0, with_id(id, &[]));
            let _ = tokio::time::timeout(wait.min(Duration::from_secs(1)), self.send(&abort)).await;
        }
        pending.finish().await;
        r
    }
}

impl Client {
    /// A bounded frontend must not display a partial directory as complete.
    pub async fn fs_list_limited(&self, dir: &[u8], wait: Duration, limit: usize) -> Result<Vec<crate::fswire::DirEntry>> {
        self.fs_call_limited(crate::fswire::OP_LS, dir, &[], wait, limit).await
    }
}

#[derive(Debug)]
pub struct DirectoryLimitExceeded;
impl std::fmt::Display for DirectoryLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("directory exceeds the client display limit") }
}
impl std::error::Error for DirectoryLimitExceeded {}

fn decode_directory_batch(bytes: &[u8], remaining: usize) -> Result<Vec<crate::fswire::DirEntry>> {
    // The batch starts with the entry count. Reject a batch that would exceed
    // the display budget before copying names or growing the accumulator.
    if let Some(count) = bytes.get(..2) {
        let n = u16::from_be_bytes([count[0], count[1]]) as usize;
        if n > remaining {
            return Err(DirectoryLimitExceeded.into());
        }
    }
    crate::fswire::decode_entries(bytes).map_err(|e| anyhow::anyhow!("{e:?}"))
}

pub(crate) struct PendingReply {
    waiting: Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>,
    id: u64,
    owner: mpsc::WeakSender<Frame>,
    runtime: tokio::runtime::Handle,
    armed: bool,
}

impl PendingReply {
    pub(crate) async fn register(
        waiting: &Arc<Mutex<HashMap<u64, mpsc::Sender<Frame>>>>,
        id: u64,
        tx: mpsc::Sender<Frame>,
    ) -> Result<Self> {
        use std::collections::hash_map::Entry;
        let runtime = tokio::runtime::Handle::current();
        let owner = tx.downgrade();
        match waiting.lock().await.entry(id) {
            Entry::Vacant(slot) => { slot.insert(tx); }
            Entry::Occupied(_) => bail!("a reply is already pending for this request ID"),
        }
        Ok(Self { waiting: waiting.clone(), id, owner, runtime, armed: true })
    }

    pub(crate) async fn finish(mut self) {
        self.remove_now().await;
        self.armed = false;
    }

    async fn remove_now(&self) {
        Self::remove_owned(&mut *self.waiting.lock().await, self.id, &self.owner);
    }

    fn remove_owned(
        waiting: &mut HashMap<u64, mpsc::Sender<Frame>>,
        id: u64,
        owner: &mpsc::WeakSender<Frame>,
    ) {
        if let Some(owner) = owner.upgrade() {
            if waiting.get(&id).is_some_and(|current| current.same_channel(&owner)) {
                waiting.remove(&id);
            }
        }
    }

    fn remove(&self) -> bool {
        if let Ok(mut waiting) = self.waiting.try_lock() {
            Self::remove_owned(&mut waiting, self.id, &self.owner);
            true
        } else {
            false
        }
    }
}

impl Drop for PendingReply {
    fn drop(&mut self) {
        if self.armed && !self.remove() {
            let waiting = self.waiting.clone();
            let id = self.id;
            let owner = self.owner.clone();
            // Captured at registration so cleanup does not rely on the
            // cancelling caller still being on a runtime thread.
            self.runtime.spawn(async move { Self::remove_owned(&mut *waiting.lock().await, id, &owner); });
        }
    }
}

#[cfg(test)]
mod directory_budget_tests {
    use super::*;
    use crate::fswire::{encode_entries, DirEntry, Kind};

    fn local_exec_fixture() -> Client {
        let opts = ClientOptions::default();
        let diagnostics = Arc::new(StdMutex::new(ConnectionDiagnostics::default()));
        let ident = Ident {
            me: crate::key_types::generate(),
            server_public: vec![],
            opts: opts.clone(),
            routes: vec![],
            diagnostics: diagnostics.clone(),
        };
        let (pong_tx, pong_rx) = mpsc::channel(1);
        Client {
            link: link::Link::new(opts.window),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            pongs: Mutex::new(pong_rx),
            pong_tx,
            next_id: std::sync::atomic::AtomicU64::new(1),
            pre: Mutex::new(None),
            ident,
            running: std::sync::atomic::AtomicBool::new(true),
            lost: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            diagnostics,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ping_deadline_also_bounds_waiting_for_the_previous_ping() {
        let client = local_exec_fixture();
        let receiver = client.pongs.lock().await;
        let began = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(1), client.ping(b"fixture", Duration::from_millis(10)),
        ).await.expect("ping must honor its own deadline while waiting for the local receiver");
        assert!(result.is_err());
        assert_eq!(began.elapsed(), Duration::from_millis(10));
        assert_eq!(client.link.unconfirmed().0, 0, "a waiting ping was not sent after its deadline");
        drop(receiver);
    }

    #[tokio::test]
    async fn ping_still_receives_a_local_pong_before_deadline() {
        let client = local_exec_fixture();
        let mut ping = Box::pin(client.ping(b"fixture", Duration::from_secs(2)));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(ping.as_mut(), &mut cx).is_pending());
        assert_eq!(client.link.unconfirmed().0, 1);
        client.pong_tx.try_send(Frame::new(wire::PONG, 0, b"fixture".to_vec())).unwrap();
        assert_eq!(ping.await.unwrap(), b"fixture");
    }

    #[tokio::test]
    async fn cancelling_step_up_before_challenge_removes_only_the_local_waiter() {
        let client = local_exec_fixture();
        let authority = crate::key_types::generate();
        let op = crate::stepup_wire::Op::Status;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut wait = Box::pin(client.elevate(
            crate::stepup_wire::Level::Sudo, &op, b"synthetic-only", &authority.public,
            Duration::from_secs(2),
        ));
        assert!(std::future::Future::poll(wait.as_mut(), &mut cx).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        assert_eq!(client.link.unconfirmed().0, 1);
        drop(wait);
        assert_eq!(client.pending_streams().await, 0, "cancelled proof wait must not retain a waiter");
        assert_eq!(client.link.unconfirmed().0, 1);
    }

    #[tokio::test]
    async fn tunnel_waiter_follows_local_handle_without_sending_close_on_drop() {
        let client = Arc::new(local_exec_fixture());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut open = Box::pin(client.tunnel_open("fixture.invalid", 7, Duration::from_secs(2)));
        assert!(std::future::Future::poll(open.as_mut(), &mut cx).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        drop(open);
        assert_eq!(client.pending_streams().await, 0, "cancelled open must release the waiter");
        assert_eq!(client.link.unconfirmed().0, 1);

        let mut open = Box::pin(client.tunnel_open("fixture.invalid", 7, Duration::from_secs(2)));
        assert!(std::future::Future::poll(open.as_mut(), &mut cx).is_pending());
        let reply = client.waiting.lock().await.get(&2).unwrap().clone();
        reply.try_send(Frame::new(crate::tunwire::TUN_READY, 0, with_id(2, &[]))).unwrap();
        drop(reply);
        let tunnel = tokio::time::timeout(Duration::from_secs(2), open).await.unwrap().unwrap();
        assert_eq!(client.pending_streams().await, 1);
        drop(tunnel);
        assert_eq!(client.pending_streams().await, 0);
        assert_eq!(client.link.unconfirmed().0, 2, "drop sends no close frame");
    }

    #[tokio::test]
    async fn explicit_transfer_abort_is_queued_before_releasing_its_waiter() {
        let client = local_exec_fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("not-opened");
        let control = TransferControl::new(None);
        let mut upload = Box::pin(client.put_file_claiming_controlled(
            UploadSource::Path(&target), b"test-path", 0o600, 0, [0; 32], Duration::from_secs(2), Some(&control), fw::FILE_PUT,
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(upload.as_mut(), &mut cx).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        assert_eq!(client.link.unconfirmed().0, 1);
        control.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), upload).await.unwrap();
        assert_eq!(result.err().unwrap().to_string(), "transfer cancelled");
        assert_eq!(client.link.unconfirmed().0, 2);
        assert_eq!(client.pending_streams().await, 0);
    }

    #[tokio::test]
    async fn create_upload_distinguishes_byte_progress_from_durable_receipt() {
        let short_wait = Duration::from_secs(8);
        let receipt_wait = Duration::from_secs(30);
        for (configure_receipt_wait, progress, receipt, expected) in [
            (false, true, true, Some("no confirmation of the upload")),
            (true, true, true, None),
            (true, false, true, Some("no confirmation of the upload")),
            (true, true, false, Some("no confirmation of the upload")),
        ] {
            let client = local_exec_fixture();
            let dir = tempfile::tempdir().unwrap();
            let source = dir.path().join("source");
            std::fs::write(&source, b"x").unwrap();
            let mut control = TransferControl::new(Some(1));
            if configure_receipt_wait {
                control = control.with_upload_receipt_wait(receipt_wait);
            }
            let mut upload = Box::pin(client.put_file_claiming_controlled(
                UploadSource::Path(&source), b"/test-path", 0o600, 1, [0; 32],
                short_wait, Some(&control), fw::FILE_CREATE,
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(std::future::Future::poll(upload.as_mut(), &mut cx).is_pending());
            let reply = client.waiting.lock().await.get(&1).unwrap().clone();
            reply.try_send(Frame::new(fw::FILE_READY, 0, with_id(1, &0u64.to_be_bytes()))).unwrap();
            tokio::select! {
                result = &mut upload => panic!("upload finished before its receipt: {result:?}"),
                () = async {
                    while client.link.unconfirmed().0 < 3 {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
            if progress {
                reply.try_send(Frame::new(fw::FILE_CREATE_PROGRESS, 0, with_id(1, &1u64.to_be_bytes()))).unwrap();
            }
            tokio::time::pause();
            let began = tokio::time::Instant::now();
            let send_receipt = async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if receipt {
                    let _ = reply.try_send(Frame::new(fw::FILE_END, 0, with_id(1, &[])));
                }
            };
            let result = tokio::select! {
                result = &mut upload => result,
                () = send_receipt => (&mut upload).await,
            };
            match expected {
                Some(error) => assert_eq!(result.unwrap_err().to_string(), error),
                None => assert_eq!(result.unwrap().bytes, 1),
            }
            let expected_wait = match (configure_receipt_wait, progress, receipt) {
                (true, true, false) => receipt_wait,
                (true, true, true) => Duration::from_secs(10),
                _ => short_wait,
            };
            let elapsed = began.elapsed();
            assert!(elapsed >= expected_wait && elapsed <= expected_wait + Duration::from_millis(2),
                "expected {expected_wait:?}, elapsed {elapsed:?}");
            assert_eq!(client.pending_streams().await, 0);
            tokio::time::resume();
        }
    }

    #[tokio::test]
    async fn pty_waiter_follows_local_handle_and_failed_opens_leave_no_entry() {
        let client = Arc::new(local_exec_fixture());
        assert!(client.pty_open(0, 80, "test").await.is_err());
        assert!(client.pty_open_owned(24, 0, "test").await.is_err());
        assert_eq!(client.pending_streams().await, 0, "invalid open must not leave a waiter");

        let borrowed = client.pty_open(24, 80, "test").await.unwrap();
        assert_eq!(client.pending_streams().await, 1);
        borrowed.close().await.unwrap();
        assert_eq!(client.pending_streams().await, 1, "borrowed handle can still read terminal exit");
        drop(borrowed);
        assert_eq!(client.pending_streams().await, 0);

        let owned = client.pty_open_owned(24, 80, "test").await.unwrap();
        assert_eq!(client.pending_streams().await, 1);
        owned.close().await.unwrap();
        assert_eq!(client.pending_streams().await, 0);
        drop(owned);

        let owned = client.pty_open_owned(24, 80, "test").await.unwrap();
        drop(owned);
        assert_eq!(client.pending_streams().await, 0);
        client.link.close();
        assert!(client.pty_open(24, 80, "test").await.is_err());
        assert!(client.pty_open_owned(24, 80, "test").await.is_err());
        assert_eq!(client.pending_streams().await, 0);
    }

    #[tokio::test]
    async fn cancelling_file_futures_removes_only_the_local_reply_waiters() {
        use std::{future::Future, task::{Context, Waker}};
        let client = local_exec_fixture();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("fixture-only");
        let mut cx = Context::from_waker(Waker::noop());
        let mut upload = Box::pin(client.put_file_claiming(
            &target, b"test-path", 0o600, 0, [0; 32], Duration::from_secs(2),
        ));
        assert!(upload.as_mut().poll(&mut cx).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        drop(upload);
        assert_eq!(client.pending_streams().await, 0);
        assert_eq!(client.link.unconfirmed().0, 1);

        let mut download = Box::pin(client.get_file(b"test-path", &target, Duration::from_secs(2)));
        assert!(download.as_mut().poll(&mut cx).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        drop(download);
        assert_eq!(client.pending_streams().await, 0);
        assert_eq!(client.link.unconfirmed().0, 2);
        assert!(!target.exists());
    }

    #[tokio::test]
    async fn exec_waiter_is_removed_after_a_local_send_error() {
        let client = local_exec_fixture();
        client.link.close();
        assert!(client.exec_with_id(7, &[b"fixture"], 10, Duration::from_secs(2)).await.is_err());
        assert_eq!(client.pending_streams().await, 0, "send error must not leave a reply waiter");
    }

    #[tokio::test]
    async fn exec_waiter_cancellation_preserves_identity_without_cancelling_remote_work() {
        use std::{future::Future, task::{Context, Waker}};
        let client = local_exec_fixture();
        let argv = [b"fixture".as_slice()];
        let mut pending = Box::pin(client.exec_with_id(7, &argv, 10, Duration::from_secs(2)));
        assert!(pending.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        assert_eq!(client.pending_streams().await, 1);
        let err = client.operation_status(7, Duration::from_secs(2)).await.err().unwrap();
        assert!(err.to_string().contains("already pending"));
        assert_eq!(client.link.unconfirmed().0, 1);
        drop(pending);
        assert_eq!(client.pending_streams().await, 0);
        // No transport is present: the queued request is untouched by local waiter cleanup.
        assert_eq!(client.link.unconfirmed().0, 1);
    }

    #[tokio::test]
    async fn stale_waiter_guard_does_not_remove_a_replacement_for_the_same_id() {
        let waiting = Arc::new(Mutex::new(HashMap::new()));
        let (original, _rx) = mpsc::channel(1);
        let old_guard = PendingReply::register(&waiting, 4, original.clone()).await.unwrap();
        let (replacement, _rx) = mpsc::channel(1);
        let err = PendingReply::register(&waiting, 4, replacement.clone()).await.err().unwrap();
        assert!(err.to_string().contains("already pending"));
        assert!(waiting.lock().await.get(&4).unwrap().same_channel(&original));
        // Simulate older call sites that can still replace a registry entry.
        waiting.lock().await.insert(4, replacement.clone());
        drop(old_guard);
        assert!(waiting.lock().await.get(&4).unwrap().same_channel(&replacement));
    }

    #[tokio::test]
    async fn directory_waiter_is_removed_synchronously_without_contention() {
        let waiting = Arc::new(Mutex::new(HashMap::new()));
        let (tx, _rx) = mpsc::channel(1);
        let guard = PendingReply::register(&waiting, 4, tx).await.unwrap();
        assert!(waiting.lock().await.contains_key(&4));
        drop(guard);
        assert!(waiting.lock().await.is_empty());
    }

    #[tokio::test]
    async fn cancelled_directory_waiter_is_removed_even_when_registry_is_busy() {
        let waiting = Arc::new(Mutex::new(HashMap::new()));
        let registry = waiting.clone();
        let (entered, registered) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (tx, _rx) = mpsc::channel(1);
            let _guard = PendingReply::register(&registry, 7, tx).await.unwrap();
            entered.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        tokio::time::timeout(Duration::from_secs(2), registered).await.unwrap().unwrap();
        let lock = waiting.lock().await;
        assert!(lock.contains_key(&7));
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        // The cancellation ran while the lock was held, forcing deferred cleanup.
        assert!(lock.contains_key(&7));
        drop(lock);
        tokio::time::timeout(Duration::from_secs(2), async {
            while waiting.lock().await.contains_key(&7) {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn backpressured_reply_delivery_leaves_the_registry_unlocked() {
        use std::{future::Future, task::{Context, Poll, Waker}};
        let waiting = Mutex::new(HashMap::new());
        let (sender, mut rx) = mpsc::channel(1);
        sender.try_send(Frame::new(wire::PONG, 0, vec![1])).unwrap();
        waiting.lock().await.insert(5, sender);
        let mut delivery = Box::pin(forward_reply(&waiting, 5, Frame::new(wire::PONG, 0, vec![2])));
        assert!(matches!(delivery.as_mut().poll(&mut Context::from_waker(Waker::noop())), Poll::Pending));
        assert!(waiting.try_lock().is_ok(), "reply backpressure must not lock the entire registry");
        assert_eq!(rx.recv().await.unwrap().payload, vec![1]);
        tokio::time::timeout(Duration::from_secs(2), delivery).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().payload, vec![2]);
    }

    #[test]
    fn directory_batch_admission_uses_the_remaining_entries() {
        let entries = [DirEntry {
            name: vec![b'a'], kind: Kind::File, size: 1, mtime: 0, mode: 0o600,
        }, DirEntry {
            name: vec![0xff, b'b'], kind: Kind::Dir, size: 0, mtime: 0, mode: 0o700,
        }];
        let body = encode_entries(44, &entries);
        let batch = &body[8..];
        assert_eq!(decode_directory_batch(batch, 2).unwrap(), entries);
        let err = decode_directory_batch(batch, 1).unwrap_err();
        assert!(err.downcast_ref::<DirectoryLimitExceeded>().is_some());
        // A fitting batch is still parsed strictly, and empty batches need no budget.
        assert!(decode_directory_batch(&batch[..batch.len() - 1], 2).is_err());
        assert!(decode_directory_batch(&[0, 0], 0).unwrap().is_empty());
    }
}


impl Client {
    async fn fs_call_limited(&self, op: u8, a: &[u8], b: &[u8], wait: Duration, limit: usize) -> Result<Vec<crate::fswire::DirEntry>> {
        use crate::fswire::*;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let req = FsReq { id, op, a: a.to_vec(), b: b.to_vec() }.encode().map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let (tx, mut rx) = mpsc::channel(256);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let r = async {
            self.send(&Frame::new(FS_REQ, 0, req)).await?;
            let mut all = Vec::new();
            loop {
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Some(f)) if f.kind == FS_RESP => {
                        let (_, rest) = split_id(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                        let remaining = limit.min(MAX_ENTRIES).saturating_sub(all.len());
                        all.extend(decode_directory_batch(rest, remaining)?);
                    }
                    Ok(Some(f)) if f.kind == FS_DONE => return Ok(all),
                    Ok(Some(f)) if f.kind == wire::ERROR => return Err(server_error(&f)),
                    Ok(Some(_)) => {}
                    _ if self.session_lost() => return Err(SessionLost.into()),
                    _ => bail!("no answer to the directory request"),
                }
            }
        }
        .await;
        pending.finish().await;
        r
    }
    async fn fs_call(&self, op: u8, a: &[u8], b: &[u8], wait: Duration) -> Result<Vec<crate::fswire::DirEntry>> {
        self.fs_call_limited(op, a, b, wait, crate::fswire::MAX_ENTRIES).await
    }
    pub async fn fs_list(&self, dir: &[u8], wait: Duration) -> Result<Vec<crate::fswire::DirEntry>> {
        self.fs_call(crate::fswire::OP_LS, dir, &[], wait).await
    }
    /// the canonical absolute path (`.` is the home directory of the account)
    pub async fn fs_real(&self, path: &[u8], wait: Duration) -> Result<Vec<u8>> {
        Ok(self.fs_call(crate::fswire::OP_REAL, path, &[], wait).await?.pop().ok_or_else(|| anyhow::anyhow!("no answer"))?.name)
    }
    pub async fn fs_stat(&self, path: &[u8], wait: Duration) -> Result<crate::fswire::DirEntry> {
        self.fs_call(crate::fswire::OP_STAT, path, &[], wait).await?.pop().ok_or_else(|| anyhow::anyhow!("no answer"))
    }
    pub async fn fs_mkdir(&self, path: &[u8], mode: u16, wait: Duration) -> Result<()> {
        self.fs_call(crate::fswire::OP_MKDIR, path, format!("{:o}", mode & 0o777).as_bytes(), wait).await.map(|_| ())
    }
    /// a file, a link (the link itself) or an EMPTY directory
    pub async fn fs_remove(&self, path: &[u8], wait: Duration) -> Result<()> {
        self.fs_call(crate::fswire::OP_RM, path, &[], wait).await.map(|_| ())
    }
    /// fails when the new name exists
    pub async fn fs_rename(&self, from: &[u8], to: &[u8], wait: Duration) -> Result<()> {
        self.fs_call(crate::fswire::OP_MV, from, to, wait).await.map(|_| ())
    }
}

impl Client {
    #[cfg(feature = "fido2")]
    pub async fn elevate_fido(
        &self,
        level: crate::stepup_wire::Level,
        op: &crate::stepup_wire::Op,
        device_path: &str,
        pin: Option<zeroize::Zeroizing<String>>,
        wait: Duration,
    ) -> Result<String> {
        use crate::stepup_wire::*;
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(8);
        self.waiting.lock().await.insert(id, tx);
        let r = async {
            let o = op.encode();
            let mut begin = id.to_be_bytes().to_vec();
            begin.push(level.code());
            begin.extend_from_slice(&(o.len() as u16).to_be_bytes());
            begin.extend_from_slice(&o);
            self.send(&Frame::new(FIDO_STEPUP_BEGIN, 0, begin)).await?;
            let challenge = loop {
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Some(f)) if f.kind == wire::OP_ACCEPTED => continue,
                    Ok(Some(f)) if f.kind == FIDO_STEPUP_CHALLENGE => break f,
                    Ok(Some(f)) if f.kind == STEPUP_RESULT => {
                        let (_, st, _) =
                            decode_result(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                        bail!("{}", result_text(st))
                    }
                    Ok(Some(f)) if f.kind == wire::ERROR => return Err(server_error(&f)),
                    _ if self.session_lost() => return Err(SessionLost.into()),
                    _ => bail!("no FIDO2 step-up challenge"),
                }
            };
            let (rid, policy, data, ids) = crate::fido::decode_challenge(&challenge.payload)?;
            if rid != id {
                bail!("FIDO2 request id mismatch")
            }
            let local = crate::fido::Policy::from_env()?;
            if local.rp_id != policy.rp_id || local.user_verification != policy.user_verification {
                bail!("FIDO2 policy mismatch")
            }
            let path = device_path.to_owned();
            let hw_policy = policy.clone();
            let hw_data = data.clone();
            let assertion = tokio::task::spawn_blocking(move || {
                crate::fido::hardware_assert_any(
                    &path,
                    &hw_policy,
                    &ids,
                    &hw_data,
                    hw_policy.user_verification,
                    pin.as_ref(),
                )
            })
            .await??;
            self.send(&Frame::new(
                FIDO_STEPUP_ASSERTION,
                0,
                crate::fido::encode_assertion(id, &assertion)?,
            ))
            .await?;
            match tokio::time::timeout(wait, rx.recv()).await {
                Ok(Some(f)) if f.kind == STEPUP_RESULT => {
                    let (_, st, text) =
                        decode_result(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                    if st == R_OK {
                        let _ = self
                            .send(&Frame::new(
                                wire::OP_RESULT_ACK,
                                0,
                                id.to_be_bytes().to_vec(),
                            ))
                            .await;
                        Ok(text)
                    } else {
                        bail!("{}", result_text(st))
                    }
                }
                Ok(Some(f)) if f.kind == wire::ERROR => Err(server_error(&f)),
                _ if self.session_lost() => Err(SessionLost.into()),
                _ => bail!("no answer to FIDO2 step-up"),
            }
        }
        .await;
        self.waiting.lock().await.remove(&id);
        r
    }

    /// Asks for ONE operation that needs more than a user may do. `executor_public` is the executor's key, pinned when the machine was set up: the phrase is
    /// encrypted to it, so the gatekeeper in between cannot read it. Returns the text the operation answered with.
    pub async fn elevate(&self, level: crate::stepup_wire::Level, op: &crate::stepup_wire::Op, phrase: &[u8], executor_public: &[u8], wait: Duration) -> Result<String> {
        use crate::stepup_wire::*;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel(8);
        let pending = PendingReply::register(&self.waiting, id, tx).await?;
        let r = async {
            let hybrid = hybrid_required(level);
            if hybrid && !cfg!(feature = "hybrid-signatures") {
                bail!("hybrid step-up is unavailable");
            }
            #[cfg(feature = "hybrid-signatures")]
            let keys = if hybrid {
                Some(crate::hybrid_signature::handshake_keys(
                    proof_context(level), &self.ident.me.public, executor_public,
                )?)
            } else { None };
            let mut hs = snow::Builder::new(NOISE_XK.parse()?)
                .local_private_key(&self.ident.me.private)
                .remote_public_key(executor_public)
                .prologue(&proof_prologue(id, level, op, executor_public, hybrid))
                .build_initiator()?;
            let mut buf = vec![0u8; proof_buffer(hybrid)];
            let n = hs.write_message(&[], &mut buf)?;
            self.send(&Frame::new(STEPUP_BEGIN, 0, encode_begin(id, level, op, &buf[..n]))).await?;
            let msg2 = loop {
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Some(f)) if f.kind == wire::OP_ACCEPTED => continue,
                    Ok(Some(f)) if f.kind == STEPUP_CHALLENGE => break decode_proof_msg(&f.payload, hybrid).map_err(|e| anyhow::anyhow!("{e:?}"))?.1.to_vec(),
                    Ok(Some(f)) if f.kind == STEPUP_RESULT => {
                        let (_, st, _) = decode_result(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                        bail!("{}", result_text(st));
                    }
                    Ok(Some(f)) if f.kind == wire::ERROR => return Err(server_error(&f)),
                    _ if self.session_lost() => return Err(SessionLost.into()),
                    _ => bail!("no answer to the step-up request"),
                }
            };
            #[cfg(feature = "hybrid-signatures")]
            let body = keys.as_ref().map(|_| hybrid_stepup_body(
                level, hs.get_handshake_hash(), &self.ident.me.public, executor_public, b'R',
            ));
            let mut scratch = vec![0u8; proof_buffer(hybrid)];
            let size = hs.read_message(&msg2, &mut scratch)?;
            let mut payload = zeroize::Zeroizing::new(phrase.to_vec());
            #[cfg(feature = "hybrid-signatures")]
            if let Some(((own, pin), body)) = keys.zip(body) {
                let proof = crate::hybrid_signature::SignatureEnvelope::decode(&scratch[..size])?;
                pin.verify(&body, &proof)?;
                payload.extend_from_slice(&own.sign(&hybrid_stepup_body(
                    level, hs.get_handshake_hash(), &self.ident.me.public, executor_public, b'I',
                ))?.encode());
            } else if size != 0 {
                bail!("unexpected classical step-up payload");
            }
            #[cfg(not(feature = "hybrid-signatures"))]
            if size != 0 { bail!("unexpected classical step-up payload"); }
            let n = hs.write_message(&payload, &mut buf)?;
            self.send(&Frame::new(STEPUP_PROOF, 0, encode_msg(id, &buf[..n]))).await?;
            match tokio::time::timeout(wait, rx.recv()).await {
                Ok(Some(f)) if f.kind == STEPUP_RESULT => {
                    let (_, st, text) = decode_result(&f.payload).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                    if st == R_OK {
                        let _ = self.send(&Frame::new(wire::OP_RESULT_ACK, 0, id.to_be_bytes().to_vec())).await;
                        Ok(text)
                    } else { bail!("{}", result_text(st)) }
                }
                Ok(Some(f)) if f.kind == wire::ERROR => Err(server_error(&f)),
                _ if self.session_lost() => Err(SessionLost.into()),
                _ => bail!("no answer to the step-up proof"),
            }
        }
        .await;
        pending.finish().await;
        r
    }
}

fn result_text(status: u8) -> &'static str {
    match status {
        crate::stepup_wire::R_LOCKED => "step-up locked",
        crate::stepup_wire::R_EXPIRED => "step-up expired",
        crate::stepup_wire::R_UNKNOWN => "operation result is UNKNOWN",
        _ => "step-up denied",
    }
}

impl Client {
    /// Presents the code of an open enrolment window. Blocks until the owner has compared the fingerprints and answered (or the window ends).
    /// Only possible on a connection that has not logged in; the key of this client is the one that is being added.
    pub async fn enroll(&self, code: &str, label: &str, wait: Duration) -> Result<()> {
        let mut guard = self.pre.lock().await;
        let Some(pre) = guard.as_mut() else { bail!("already logged in") };
        let payload = crate::enroll_wire::encode_request(code, label).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        write_msg(&mut pre.wr, &pre.sec.seal(&Frame::new(crate::enroll_wire::ENROLL, 0, payload))?).await?;
        let msg = tokio::time::timeout(wait, read_msg(&mut pre.rd)).await.map_err(|_| anyhow::anyhow!("no answer from the owner"))??;
        let f = pre.sec.open(&msg)?;
        if f.kind == crate::enroll_wire::ENROLL_OK { Ok(()) } else { bail!("enrolment refused") }
    }
}
