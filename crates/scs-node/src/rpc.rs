//! Loopback HTTP for the devnet miner hand-off.
//!
//! Three routes, one request per connection:
//!
//! - `GET /template` returns a version-1 job file.
//! - `POST /submit` takes the solved header as hex, or a miner stdout that
//!   contains `blob = "..."`.
//! - `GET /tip` reports the tip height and block id.
//! - `GET /status` reports the headers-first sync phase. Without a sync
//!   overlay that is `Idle` at genesis and `Synced` after a block.
//!   `reorg_refused` is the provisional B-N6 flag.
//!
//! The listener must be a loopback address. Each request's `Host` header
//! must name a loopback host as well, so a public DNS name that rebinds to
//! `127.0.0.1` is refused. A request has five seconds in total. `/submit`
//! runs the cheap header checks before it asks for a RandomX hash, and it
//! does not hash after that deadline. This is not a peer-to-peer protocol
//! and not Stratum. How a miner gets work is still open (`docs/mining.md`);
//! this is the devnet's local choice.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scs_crypto::pq::spend::decode_canonical;
use scs_emission::network::TESTNET_NETWORK_ID;
use scs_ledger::{BlockDelta, LedgerError, Nullifier, Root, Spend, TreeHasher};

use crate::chain::Chain;
use crate::header::{HEADER_LEN, NONCE_OFFSET};
use crate::pow::HASH_ORDER;
use crate::shielded::DevnetState;

pub use crate::pow::HeaderHasher;

/// One row of `GET /peers`. The RPC copies this list and then writes it,
/// so the peer runtime is not blocked on the HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerLine {
    /// Remote socket, as text.
    pub address: String,
    /// `inbound` or `outbound`.
    pub direction: String,
    /// `handshake` or `ready`.
    pub state: String,
    /// Height advertised by that peer.
    pub best_height: u64,
}

/// A snapshot of devnet peers. Implemented by `scs-p2p`. `scs-node` does
/// not depend on that crate.
pub trait PeerSource: Send + Sync {
    /// Current peers. Keep this short. Do not wait on the network.
    fn peers(&self) -> Vec<PeerLine>;
}

/// No peers. `GET /peers` is empty.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPeers;

impl PeerSource for NoPeers {
    fn peers(&self) -> Vec<PeerLine> {
        Vec::new()
    }
}

/// Headers-first sync, as `GET /status` prints it.
///
/// `phase` is `Idle`, `HeadersSync`, `BlocksSync`, or `Synced`.
/// `reorg_refused` is set when a fork was deeper than the provisional reorg
/// limit (**B-N6**) and the old tip was kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusLine {
    /// `SyncPhase::as_str`.
    pub phase: &'static str,
    /// Connected tip height.
    pub height: u64,
    /// Connected tip block id.
    pub tip_id: [u8; 32],
    /// A too-deep fork was refused. **PROVISIONAL B-N6.**
    pub reorg_refused: bool,
    /// Cumulative work of the connected tip. **PROVISIONAL B-N18.**
    pub cumulative_work: [u8; 32],
}

/// Chain calls for the loopback RPC when `scs-p2p` owns the devnet state.
///
/// `scs-node` formats nothing here. The implementor returns the response body.
pub trait DevnetChain: Send + Sync {
    /// `GET /template` body.
    ///
    /// # Errors
    ///
    /// The chain cannot build a template.
    fn template(&self) -> Result<String, String>;

    /// `POST /submit` body in, response body out.
    ///
    /// # Errors
    ///
    /// The submission is refused.
    fn submit(&self, body: &[u8]) -> Result<String, String>;

    /// `POST /spend` body.
    ///
    /// # Errors
    ///
    /// The spend is refused.
    fn spend(&self, body: &[u8]) -> Result<String, String>;

    /// `GET /tip` body.
    fn tip(&self) -> String;

    /// `GET /status` body.
    fn status(&self) -> String;
}

/// Optional sync overlay for `GET /status`.
///
/// `None` means the HTTP thread should describe the chain it is serving.
pub trait StatusSource: Send + Sync {
    /// The sync engine's view, when this process is downloading headers.
    fn overlay(&self) -> Option<StatusLine>;
}

/// `GET /status` reads the chain the HTTP thread owns.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStatus;

impl StatusSource for NoStatus {
    fn overlay(&self) -> Option<StatusLine> {
        None
    }
}

const MAX_HEADER: usize = 8_192;
const MAX_BODY: usize = 4_096;

/// Time allowed for one request, from accept through the start of hashing.
const REQUEST_BUDGET: Duration = Duration::from_secs(5);

/// A running devnet RPC thread.
#[derive(Debug)]
pub struct DevnetServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DevnetServer {
    /// Bind `addr` and serve `chain` on a background thread.
    ///
    /// `build` runs on that thread and constructs the hasher, so a RandomX
    /// cache is not built on the caller's thread. `addr` must be loopback.
    /// Port 0 asks the operating system for a free port.
    pub fn start<F, H>(addr: SocketAddr, chain: Chain, build: F) -> std::io::Result<Self>
    where
        F: FnOnce() -> Result<H, String> + Send + 'static,
        H: HeaderHasher + 'static,
    {
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        if !bound.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let listen_port = bound.port();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("scs-node".to_string())
            .spawn(move || {
                let mut hasher = match build() {
                    Ok(hasher) => hasher,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                if ready_tx.send(Ok(())).is_err() {
                    return;
                }
                let mut chain = chain;
                while !flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => handle(stream, &mut chain, &mut hasher, listen_port),
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            eprintln!("error: accept: {err}");
                            break;
                        }
                    }
                }
            })
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                addr: bound,
                shutdown,
                thread: Some(thread),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(std::io::Error::other(err))
            }
            Err(_) => {
                let _ = thread.join();
                Err(std::io::Error::other(
                    "server thread stopped before it was ready",
                ))
            }
        }
    }

    /// The address that was bound.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Ask the thread to stop and wait for it.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DevnetServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl DevnetServer {
    /// Bind `addr` and serve a chain that carries its shielded ledger.
    ///
    /// Each accepted header applies an empty ledger block at that height, so
    /// the two stay at the same height. The devnet coinbase is still a
    /// placeholder and is not inserted as a note. Rollback is not on this
    /// socket; in-process callers use [`DevnetState::rollback`], which uses
    /// one depth for both sides. **That depth is PROVISIONAL, pending
    /// Finnian's decision on B-N6.**
    ///
    /// `state` must already have genesis applied on the ledger.
    pub fn start_with_ledger<F, H, T>(
        addr: SocketAddr,
        state: DevnetState<T>,
        build: F,
    ) -> std::io::Result<Self>
    where
        F: FnOnce() -> Result<H, String> + Send + 'static,
        H: HeaderHasher + 'static,
        T: TreeHasher + Clone + Send + 'static,
    {
        Self::start_with_ledger_and_peers(addr, state, build, Arc::new(NoPeers))
    }

    /// [`Self::start_with_ledger`] plus a read-only peer list for `GET /peers`.
    ///
    /// `peers` is read on the HTTP thread and must not block the peer runtime.
    pub fn start_with_ledger_and_peers<F, H, T, P>(
        addr: SocketAddr,
        state: DevnetState<T>,
        build: F,
        peers: Arc<P>,
    ) -> std::io::Result<Self>
    where
        F: FnOnce() -> Result<H, String> + Send + 'static,
        H: HeaderHasher + 'static,
        T: TreeHasher + Clone + Send + 'static,
        P: PeerSource + 'static,
    {
        Self::start_with_status(addr, state, build, peers, Arc::new(NoStatus))
    }

    /// [`Self::start_with_ledger_and_peers`] plus `GET /status`.
    ///
    /// When `status.overlay()` is `Some`, that line is the body. Otherwise
    /// the body is this process's chain: `Idle` at genesis and `Synced`
    /// after a block, with `reorg_refused=0`.
    pub fn start_with_status<F, H, T, P, S>(
        addr: SocketAddr,
        state: DevnetState<T>,
        build: F,
        peers: Arc<P>,
        status: Arc<S>,
    ) -> std::io::Result<Self>
    where
        F: FnOnce() -> Result<H, String> + Send + 'static,
        H: HeaderHasher + 'static,
        T: TreeHasher + Clone + Send + 'static,
        P: PeerSource + 'static,
        S: StatusSource + 'static,
    {
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        if !bound.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let listen_port = bound.port();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("scs-node".to_string())
            .spawn(move || {
                let mut hasher = match build() {
                    Ok(hasher) => hasher,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                if ready_tx.send(Ok(())).is_err() {
                    return;
                }
                let mut state = state;
                while !flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            handle_shielded(
                                stream,
                                &mut state,
                                &mut hasher,
                                listen_port,
                                peers.as_ref(),
                                status.as_ref(),
                            );
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            eprintln!("error: accept: {err}");
                            break;
                        }
                    }
                }
            })
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                addr: bound,
                shutdown,
                thread: Some(thread),
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(std::io::Error::other(err))
            }
            Err(_) => {
                let _ = thread.join();
                Err(std::io::Error::other(
                    "server thread stopped before it was ready",
                ))
            }
        }
    }

    /// Serve `chain` on loopback. `scs-p2p` uses this so `POST /submit` and
    /// block relay share one chain.
    ///
    /// # Errors
    ///
    /// `addr` is not loopback, or the socket cannot be bound.
    pub fn start_with_chain<C, P>(
        addr: SocketAddr,
        chain: Arc<C>,
        peers: Arc<P>,
    ) -> std::io::Result<Self>
    where
        C: DevnetChain + 'static,
        P: PeerSource + 'static,
    {
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        if !bound.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "listen address is not a loopback address",
            ));
        }
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&shutdown);
        let listen_port = bound.port();
        let thread = thread::Builder::new()
            .name("scs-node".to_string())
            .spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            handle_chain(stream, chain.as_ref(), peers.as_ref(), listen_port);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(err) => {
                            eprintln!("error: accept: {err}");
                            break;
                        }
                    }
                }
            })
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        Ok(Self {
            addr: bound,
            shutdown,
            thread: Some(thread),
        })
    }
}

fn handle_chain(
    mut stream: TcpStream,
    chain: &dyn DevnetChain,
    peers: &dyn PeerSource,
    listen_port: u16,
) {
    let deadline = Instant::now() + REQUEST_BUDGET;
    let _ = stream.set_write_timeout(Some(REQUEST_BUDGET));
    let request = match read_request(&mut stream, deadline, listen_port) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_response(&mut stream, 400, "Bad Request", &err);
            return;
        }
    };
    let (status, reason, body) = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/template") => match chain.template() {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/submit") => match chain.submit(&request.body) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/spend") => match chain.spend(&request.body) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("GET", "/tip") => (200, "OK", chain.tip()),
        ("GET", "/status") => (200, "OK", chain.status()),
        ("GET", "/peers") => (200, "OK", peer_body(peers)),
        (_, "/template" | "/submit" | "/tip" | "/spend" | "/peers" | "/status") => (
            405,
            "Method Not Allowed",
            "method not allowed\n".to_string(),
        ),
        _ => (404, "Not Found", "not found\n".to_string()),
    };
    let _ = write_response(&mut stream, status, reason, &body);
}

fn handle_shielded<H: HeaderHasher, T: TreeHasher + Clone>(
    mut stream: TcpStream,
    state: &mut DevnetState<T>,
    hasher: &mut H,
    listen_port: u16,
    peers: &dyn PeerSource,
    status: &dyn StatusSource,
) {
    let deadline = Instant::now() + REQUEST_BUDGET;
    let _ = stream.set_write_timeout(Some(REQUEST_BUDGET));
    let request = match read_request(&mut stream, deadline, listen_port) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_response(&mut stream, 400, "Bad Request", &err);
            return;
        }
    };
    let (status, reason, body) = respond_shielded(state, hasher, &request, deadline, peers, status);
    let _ = write_response(&mut stream, status, reason, &body);
}

fn respond_shielded<H: HeaderHasher, T: TreeHasher + Clone>(
    state: &mut DevnetState<T>,
    hasher: &mut H,
    request: &Request,
    deadline: Instant,
    peers: &dyn PeerSource,
    status: &dyn StatusSource,
) -> (u16, &'static str, String) {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/template") => match template(state.chain()) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/submit") => match submit_shielded(state, hasher, &request.body, deadline) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/spend") => match spend_shielded(state.ledger(), &request.body) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("GET", "/tip") => (
            200,
            "OK",
            format!(
                "height={}\nid={}\nhash_compare={HASH_ORDER}\nledger_next={}\n",
                state.chain().tip_height(),
                hex_encode(&state.chain().tip_id()),
                state.ledger().next_height(),
            ),
        ),
        ("GET", "/peers") => (200, "OK", peer_body(peers)),
        ("GET", "/status") => (200, "OK", status_body(state.chain(), status)),
        (_, "/template" | "/submit" | "/tip" | "/spend" | "/peers" | "/status") => (
            405,
            "Method Not Allowed",
            "method not allowed\n".to_string(),
        ),
        _ => (404, "Not Found", "not found\n".to_string()),
    }
}

fn status_body(chain: &Chain, status: &dyn StatusSource) -> String {
    let line = status.overlay().unwrap_or(StatusLine {
        phase: if chain.tip_height() == 0 {
            "Idle"
        } else {
            "Synced"
        },
        height: chain.tip_height(),
        tip_id: chain.tip_id(),
        reorg_refused: false,
        cumulative_work: [0u8; 32],
    });
    format!(
        "phase={}\nheight={}\nid={}\nreorg_refused={}\nwork={}\n",
        line.phase,
        line.height,
        hex_encode(&line.tip_id),
        u8::from(line.reorg_refused),
        hex_encode(&line.cumulative_work),
    )
}

fn peer_body(peers: &dyn PeerSource) -> String {
    let rows = peers.peers();
    let mut body = format!("count={}\n", rows.len());
    for row in rows {
        body.push_str(&format!(
            "peer address={} direction={} state={} height={}\n",
            row.address, row.direction, row.state, row.best_height
        ));
    }
    body
}

fn submit_shielded<H: HeaderHasher, T: TreeHasher + Clone>(
    state: &mut DevnetState<T>,
    hasher: &mut H,
    body: &[u8],
    deadline: Instant,
) -> Result<String, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not utf-8".to_string())?;
    let bytes = parse_submission(text)?;
    let now = unix_now()?;
    let height = state
        .chain()
        .tip_height()
        .checked_add(1)
        .ok_or_else(|| "height overflow".to_string())?;
    let delta = BlockDelta {
        height,
        spends: Vec::new(),
        commitments: Vec::new(),
        coinbase: Vec::new(),
    };
    let mut hasher = DeadlineHasher {
        inner: hasher,
        deadline,
    };
    match state.accept_solved(&bytes, &mut hasher, now, delta) {
        Ok(id) => {
            let height = state.chain().tip_height();
            eprintln!("accepted height {height}");
            Ok(format!(
                "accepted\nheight={height}\nid={}\nledger_next={}\n",
                hex_encode(&id),
                state.ledger().next_height(),
            ))
        }
        Err(err) => Err(err.to_string()),
    }
}

fn handle<H: HeaderHasher>(
    mut stream: TcpStream,
    chain: &mut Chain,
    hasher: &mut H,
    listen_port: u16,
) {
    let deadline = Instant::now() + REQUEST_BUDGET;
    let _ = stream.set_write_timeout(Some(REQUEST_BUDGET));
    let request = match read_request(&mut stream, deadline, listen_port) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_response(&mut stream, 400, "Bad Request", &err);
            return;
        }
    };
    let (status, reason, body) = respond(chain, hasher, &request, deadline);
    let _ = write_response(&mut stream, status, reason, &body);
}

fn respond<H: HeaderHasher>(
    chain: &mut Chain,
    hasher: &mut H,
    request: &Request,
    deadline: Instant,
) -> (u16, &'static str, String) {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/template") => match template(chain) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/submit") => match submit(chain, hasher, &request.body, deadline) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/spend") => match spend_without_ledger(&request.body) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("GET", "/tip") => (
            200,
            "OK",
            format!(
                "height={}\nid={}\nhash_compare={HASH_ORDER}\n",
                chain.tip_height(),
                hex_encode(&chain.tip_id()),
            ),
        ),
        ("GET", "/status") => (200, "OK", status_body(chain, &NoStatus)),
        (_, "/template" | "/submit" | "/tip" | "/spend" | "/status") => (
            405,
            "Method Not Allowed",
            "method not allowed\n".to_string(),
        ),
        _ => (404, "Not Found", "not found\n".to_string()),
    }
}

/// `POST /spend` body: `nullifier = "<64 hex>"` and `anchor = "<64 hex>"`.
///
/// A non-canonical nullifier is refused before any ledger lookup. The chain
/// tip does not move. This listener has no shielded ledger, so a canonical
/// spend is also refused rather than applied.
fn spend_without_ledger(body: &[u8]) -> Result<String, String> {
    let (_nullifier, _anchor) = spend_fields(body)?;
    Err("this listener has no shielded ledger".to_string())
}

/// Validate a spend against the wired ledger. Nothing is applied: a devnet
/// block still carries only the coinbase, so accepting the spend here would
/// move the ledger without the chain.
/// `POST /spend` against `state`. Nothing is appended.
///
/// # Errors
///
/// The body is malformed or the ledger refuses the spend.
pub fn spend_reply<T: TreeHasher + Clone>(
    ledger: &scs_ledger::LedgerState<T>,
    body: &[u8],
) -> Result<String, String> {
    spend_shielded(ledger, body)
}

fn spend_shielded<T: TreeHasher + Clone>(
    ledger: &scs_ledger::LedgerState<T>,
    body: &[u8],
) -> Result<String, String> {
    let (nullifier, anchor) = spend_fields(body)?;
    let delta = BlockDelta {
        height: ledger.next_height(),
        spends: vec![Spend {
            nullifier: Nullifier::from_bytes(nullifier),
            anchor: Root::from_bytes(anchor),
        }],
        commitments: Vec::new(),
        coinbase: Vec::new(),
    };
    // `check` does not apply. A refused or accepted validation leaves the
    // chain tip and the ledger digest where they were.
    ledger.check(&delta).map_err(spend_ledger_error)?;
    // Maturity is the ledger rule: a coinbase note is not in the tree, and
    // so has no anchor, until `h + maturity - 1`. `check` refuses that spend.
    Ok("validated\nnot-appended\n".to_string())
}

fn spend_fields(body: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not utf-8".to_string())?;
    let nullifier = quoted_field(text, "nullifier")?;
    let anchor = quoted_field(text, "anchor")?;
    if decode_canonical(&nullifier).is_none() {
        return Err("nullifier is non-canonical".to_string());
    }
    Ok((nullifier, anchor))
}

fn quoted_field(body: &str, key: &str) -> Result<[u8; 32], String> {
    let marker = format!("{key} = \"");
    let Some((_, rest)) = body.split_once(&marker) else {
        return Err(format!("missing {key}"));
    };
    let Some(hex) = rest.split('"').next() else {
        return Err(format!("missing {key}"));
    };
    let bytes = hex_decode(hex)?;
    bytes
        .try_into()
        .map_err(|_| format!("{key} is not 32 bytes"))
}

fn spend_ledger_error(err: LedgerError) -> String {
    match err {
        LedgerError::NonCanonical(kind) => format!("{kind} is non-canonical"),
        other => other.to_string(),
    }
}

fn rejected(err: String) -> (u16, &'static str, String) {
    eprintln!("rejected: {err}");
    (400, "Bad Request", format!("rejected\n{err}\n"))
}

fn template(chain: &Chain) -> Result<String, String> {
    let now = unix_now()?;
    let built = chain.template(now).map_err(|err| err.to_string())?;
    let blob = built.header_bytes();
    Ok(format!(
        "version = 1\n\
         network = \"{TESTNET_NETWORK_ID}\"\n\
         blob = \"{}\"\n\
         nonce_offset = {NONCE_OFFSET}\n\
         target = \"{}\"\n\
         target_rule = \"{HASH_ORDER}\"\n\
         start_nonce = 0\n",
        hex_encode(&blob),
        hex_encode(&built.header().target),
    ))
}

fn submit<H: HeaderHasher>(
    chain: &mut Chain,
    hasher: &mut H,
    body: &[u8],
    deadline: Instant,
) -> Result<String, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not utf-8".to_string())?;
    let bytes = parse_submission(text)?;
    let now = unix_now()?;
    // Cheap checks run inside `accept_solved` before `hash_header`. This
    // gate is what `hash_header` calls first, so a request past its deadline
    // is not hashed.
    let mut hasher = DeadlineHasher {
        inner: hasher,
        deadline,
    };
    match chain.accept_solved(&bytes, &mut hasher, now) {
        Ok(id) => {
            let height = chain.tip_height();
            eprintln!("accepted height {height}");
            Ok(format!(
                "accepted\nheight={height}\nid={}\n",
                hex_encode(&id)
            ))
        }
        Err(err) => Err(err.to_string()),
    }
}

/// Header bytes from a `POST /submit` body.
///
/// # Errors
///
/// The body is not UTF-8 or does not carry one header.
pub fn parse_solved_submission(body: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not utf-8".to_string())?;
    parse_submission(text)
}

fn parse_submission(body: &str) -> Result<Vec<u8>, String> {
    let text = if let Some((_, rest)) = body.split_once("blob = \"") {
        match rest.split('"').next() {
            Some(hex) => hex,
            None => return Err("submission has no blob".to_string()),
        }
    } else {
        body.trim()
    };
    let bytes = hex_decode(text)?;
    if bytes.len() != HEADER_LEN {
        return Err(format!(
            "header is {} bytes; version 1 is {HEADER_LEN}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("hex length is odd".to_string());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("hex digit".to_string()),
    }
}

/// Refuses to call `inner` once `deadline` has passed. `accept_solved` calls
/// `hash_header` only after the cheap checks, so this is the RandomX gate.
struct DeadlineHasher<'a, H> {
    inner: &'a mut H,
    deadline: Instant,
}

impl<H: HeaderHasher> HeaderHasher for DeadlineHasher<'_, H> {
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String> {
        if Instant::now() >= self.deadline {
            return Err("request deadline exceeded".to_string());
        }
        self.inner.hash_header(header)
    }
}

fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "the clock is before 1970".to_string())
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_request(
    stream: &mut TcpStream,
    deadline: Instant,
    listen_port: u16,
) -> Result<Request, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() > MAX_HEADER {
            return Err("request header is too large".to_string());
        }
        let n = read_within(
            stream,
            &mut tmp,
            deadline,
            "connection closed before the request",
            "could not read the request",
        )?;
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "request header is not utf-8".to_string())?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(|| "empty request".to_string())?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| "no method".to_string())?
        .to_string();
    let path = parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| "no path".to_string())?
        .to_string();
    let version = parts.next().ok_or_else(|| "no HTTP version".to_string())?;
    if parts.next().is_some() || (version != "HTTP/1.0" && version != "HTTP/1.1") {
        return Err("bad request line".to_string());
    }
    if path.contains(['?', ' ', '\r', '\n']) {
        return Err("bad path".to_string());
    }
    let mut length = None;
    let mut host = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("bad header".to_string());
        };
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("two content lengths".to_string());
            }
            let n: usize = value
                .trim()
                .parse()
                .map_err(|_| "bad content length".to_string())?;
            if n > MAX_BODY {
                return Err("body is too large".to_string());
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err("two host headers".to_string());
            }
            host = Some(value.trim().to_string());
        }
    }
    let host = host.ok_or_else(|| "host is not loopback".to_string())?;
    loopback_host(&host, listen_port)?;
    let need = if method == "POST" {
        length.ok_or_else(|| "POST needs a content length".to_string())?
    } else {
        length.unwrap_or(0)
    };
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < need {
        let n = read_within(
            stream,
            &mut tmp,
            deadline,
            "body ended early",
            "could not read the body",
        )?;
        let room = need - body.len();
        body.extend_from_slice(&tmp[..n.min(room)]);
    }
    body.truncate(need);
    Ok(Request { method, path, body })
}

fn read_within(
    stream: &mut TcpStream,
    tmp: &mut [u8],
    deadline: Instant,
    closed: &str,
    fail: &str,
) -> Result<usize, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("request deadline exceeded".to_string());
    }
    let _ = stream.set_read_timeout(Some(remaining));
    match stream.read(tmp) {
        Ok(0) => Err(closed.to_string()),
        Ok(n) => Ok(n),
        Err(err)
            if err.kind() == std::io::ErrorKind::TimedOut
                || err.kind() == std::io::ErrorKind::WouldBlock =>
        {
            Err("request deadline exceeded".to_string())
        }
        Err(_) => Err(fail.to_string()),
    }
}

/// `Host` must be a loopback name. A port, when present, must be the port
/// this process bound. A public name that happens to resolve here is refused.
fn loopback_host(value: &str, listen_port: u16) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 253 || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("host is not loopback".to_string());
    }
    let (host, port) = split_host(value)?;
    if port.is_some_and(|port| port != listen_port) {
        return Err("host is not loopback".to_string());
    }
    let ok = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("::1");
    if ok {
        Ok(())
    } else {
        Err("host is not loopback".to_string())
    }
}

fn split_host(value: &str) -> Result<(&str, Option<u16>), String> {
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err("host is not loopback".to_string());
        };
        if host.is_empty() {
            return Err("host is not loopback".to_string());
        }
        if after.is_empty() {
            return Ok((host, None));
        }
        let Some(port) = after.strip_prefix(':') else {
            return Err("host is not loopback".to_string());
        };
        let port: u16 = port
            .parse()
            .map_err(|_| "host is not loopback".to_string())?;
        return Ok((host, Some(port)));
    }
    if value.matches(':').count() > 1 {
        return Ok((value, None));
    }
    if let Some((host, port)) = value.split_once(':') {
        if host.is_empty() || port.is_empty() {
            return Err("host is not loopback".to_string());
        }
        let port: u16 = port
            .parse()
            .map_err(|_| "host is not loopback".to_string())?;
        return Ok((host, Some(port)));
    }
    Ok((value, None))
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let bytes = body.as_bytes();
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )?;
    stream.write_all(bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainParams;
    use crate::uint256::U256;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn blob_of(body: &str) -> String {
        body.split("blob = \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("job blob")
            .to_string()
    }

    struct FixedHasher([u8; 32]);

    impl HeaderHasher for FixedHasher {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            Ok(self.0)
        }
    }

    fn exchange(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    }

    fn body_of(response: &str) -> &str {
        response.split("\r\n\r\n").nth(1).unwrap_or(response)
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn a_noncanonical_nullifier_spend_is_refused_and_the_tip_stays() {
        let chain = Chain::open(ChainParams::devnet_only(now().saturating_sub(120))).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let mut alias = [0u8; 32];
        alias[..4].copy_from_slice(&1u32.to_le_bytes());
        let alias = scs_crypto::pq::spend::noncanonical_alias(&alias).unwrap();
        let body = format!(
            "nullifier = \"{}\"\nanchor = \"{}\"\n",
            hex_encode(&alias),
            hex_encode(&[0u8; 32])
        );
        let request = format!(
            "POST /spend HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(server.addr(), &request);
        assert!(
            response.starts_with("HTTP/1.1 400") && response.contains("non-canonical"),
            "{response}"
        );
        let tip = exchange(
            server.addr(),
            "GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(body_of(&tip).contains("height=0"), "{tip}");
    }

    #[test]
    fn a_wired_spend_checks_canonical_anchor_and_maturity_without_moving() {
        use crate::{DevnetState, ProvisionalDevnetTree};
        use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, NoteCommitment};

        let mut state = DevnetState::open(
            now().saturating_sub(120),
            ProvisionalDevnetTree,
            LedgerParams {
                tree_depth: 8,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 4,
                coinbase_maturity: 2,
            },
            4,
        )
        .unwrap();
        state
            .apply_genesis(BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: vec![NoteCommitment::from_bytes([7u8; 32])],
            })
            .unwrap();
        let live = *state.ledger().root().as_bytes();
        let mut probe = state.ledger().clone();
        probe
            .apply(BlockDelta {
                height: 1,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            })
            .unwrap();
        let immature = *probe.root().as_bytes();
        assert_ne!(live, immature);
        let server = DevnetServer::start_with_ledger("127.0.0.1:0".parse().unwrap(), state, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let nullifier = {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&1u32.to_le_bytes());
            bytes
        };

        let unknown = post_spend(server.addr(), &nullifier, &[0u8; 32]);
        assert!(unknown.starts_with("HTTP/1.1 400"), "{unknown}");
        assert!(!unknown.contains("non-canonical"), "{unknown}");

        // The root that contains the coinbase does not exist until
        // `h + maturity - 1`. Naming it is refused, and nothing is applied.
        let early = post_spend(server.addr(), &nullifier, &immature);
        assert!(early.starts_with("HTTP/1.1 400"), "{early}");
        assert!(!early.contains("non-canonical"), "{early}");

        let ok = post_spend(server.addr(), &nullifier, &live);
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(body_of(&ok).contains("not-appended"), "{ok}");

        let tip = exchange(
            server.addr(),
            "GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(body_of(&tip).contains("height=0"), "{tip}");
        assert!(body_of(&tip).contains("ledger_next=1"), "{tip}");
    }

    fn post_spend(addr: SocketAddr, nullifier: &[u8; 32], anchor: &[u8; 32]) -> String {
        let body = format!(
            "nullifier = \"{}\"\nanchor = \"{}\"\n",
            hex_encode(nullifier),
            hex_encode(anchor)
        );
        let request = format!(
            "POST /spend HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        exchange(addr, &request)
    }

    #[test]
    fn template_submit_and_tip_round_trip() {
        let params = ChainParams::devnet_only(now().saturating_sub(30));
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let addr = server.addr();
        assert!(addr.ip().is_loopback());

        let template = exchange(addr, "GET /template HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(template.starts_with("HTTP/1.1 200"));
        let body = body_of(&template);
        assert!(body.contains("target_rule = \"le-at-most\""));
        let hex = blob_of(body);
        let submit = format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let accepted = exchange(addr, &submit);
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        assert!(body_of(&accepted).contains("accepted"));
        assert!(body_of(&accepted).contains("height=1"));

        let tip = exchange(addr, "GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(body_of(&tip).contains("height=1"));
        assert!(body_of(&tip).contains("hash_compare=le-at-most"));

        let again = exchange(addr, &submit);
        assert!(again.starts_with("HTTP/1.1 400"));
        assert!(body_of(&again).starts_with("rejected"));
    }

    #[test]
    fn miner_stdout_is_accepted_as_a_submission() {
        let params = ChainParams::devnet_only(now().saturating_sub(30));
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([9u8; 32]))
        })
        .unwrap();
        let template = exchange(
            server.addr(),
            "GET /template HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        let stdout = format!(
            "found = true\nnonce = 0\nhash = \"{}\"\nblob = \"{}\"\n",
            "ab".repeat(32),
            blob_of(body_of(&template))
        );
        let request = format!(
            "POST /submit HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{stdout}",
            stdout.len()
        );
        let accepted = exchange(server.addr(), &request);
        assert!(body_of(&accepted).contains("height=1"), "{accepted}");
    }

    #[test]
    fn a_hash_that_misses_the_target_is_rejected() {
        let target = U256::from_u64(1);
        let params = ChainParams::devnet_only(now().saturating_sub(30)).with_genesis_target(target);
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0xff; 32]))
        })
        .unwrap();
        let template = exchange(
            server.addr(),
            "GET /template HTTP/1.1\r\nHost: [::1]\r\n\r\n",
        );
        let hex = blob_of(body_of(&template));
        let request = format!(
            "POST /submit HTTP/1.1\r\nHost: [::1]\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let rejected = exchange(server.addr(), &request);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        let tip = exchange(server.addr(), "GET /tip HTTP/1.1\r\nHost: ::1\r\n\r\n");
        assert!(body_of(&tip).contains("height=0"));
    }

    #[test]
    fn unknown_paths_and_public_binds_are_refused() {
        let chain = Chain::open(ChainParams::devnet_only(1_700_000_000)).unwrap();
        let err = DevnetServer::start("0.0.0.0:9".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let chain = Chain::open(ChainParams::devnet_only(now().saturating_sub(30))).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let missing = exchange(
            server.addr(),
            "GET /peer HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(missing.starts_with("HTTP/1.1 404"));
        let wrong = exchange(
            server.addr(),
            "POST /template HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(wrong.starts_with("HTTP/1.1 405"));
    }

    #[test]
    fn host_must_name_loopback() {
        assert!(loopback_host("127.0.0.1", 18332).is_ok());
        assert!(loopback_host("localhost", 18332).is_ok());
        assert!(loopback_host("LOCALHOST", 18332).is_ok());
        assert!(loopback_host("[::1]", 18332).is_ok());
        assert!(loopback_host("::1", 18332).is_ok());
        assert!(loopback_host("127.0.0.1:18332", 18332).is_ok());
        assert!(loopback_host("[::1]:18332", 18332).is_ok());
        assert!(loopback_host("localhost:18332", 18332).is_ok());
        assert!(loopback_host("127.0.0.1:80", 18332).is_err());
        assert!(loopback_host("rebinding.example", 18332).is_err());
        assert!(loopback_host("127.0.0.1.rebinding.example", 18332).is_err());
        assert!(loopback_host("0.0.0.0", 18332).is_err());
        assert!(loopback_host("", 18332).is_err());
    }

    #[test]
    fn a_rebinding_host_is_refused_without_hashing() {
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let chain = Chain::open(ChainParams::devnet_only(now().saturating_sub(30))).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, move || {
            Ok(CountingHasher {
                calls: seen,
                hash: [0u8; 32],
            })
        })
        .unwrap();
        let addr = server.addr();
        let template = exchange(
            addr,
            &format!("GET /template HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        );
        assert!(template.starts_with("HTTP/1.1 200"), "{template}");
        let hex = blob_of(body_of(&template));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let rebinding = format!(
            "POST /submit HTTP/1.1\r\nHost: rebinding.example\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let rejected = exchange(addr, &rebinding);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        assert!(body_of(&rejected).contains("loopback"), "{rejected}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let wrong_port = format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let rejected = exchange(addr, &wrong_port);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let missing = format!(
            "POST /submit HTTP/1.1\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let rejected = exchange(addr, &missing);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let tip = exchange(addr, &format!("GET /tip HTTP/1.1\r\nHost: {addr}\r\n\r\n"));
        assert!(body_of(&tip).contains("height=0"), "{tip}");

        let mut tampered = hex.clone().into_bytes();
        tampered[0] = if tampered[0] == b'0' { b'1' } else { b'0' };
        let tampered = String::from_utf8(tampered).unwrap();
        let bad = format!(
            "POST /submit HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{tampered}",
            tampered.len()
        );
        let rejected = exchange(addr, &bad);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "cheap checks hashed");

        let ok = format!(
            "POST /submit HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let accepted = exchange(addr, &ok);
        assert!(body_of(&accepted).contains("height=1"), "{accepted}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_past_deadline_does_not_hash() {
        let mut inner = FixedHasher([0u8; 32]);
        let mut gate = DeadlineHasher {
            inner: &mut inner,
            deadline: Instant::now() - Duration::from_secs(1),
        };
        let err = gate.hash_header(&[0u8; HEADER_LEN]).unwrap_err();
        assert!(err.contains("deadline"), "{err}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let started = Instant::now();
        let err = match read_request(
            &mut server,
            Instant::now() - Duration::from_secs(1),
            addr.port(),
        ) {
            Err(err) => err,
            Ok(_) => panic!("a past deadline was accepted"),
        };
        assert!(err.contains("deadline"), "{err}");
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    struct CountingHasher {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        hash: [u8; 32],
    }

    impl HeaderHasher for CountingHasher {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.hash)
        }
    }
}
