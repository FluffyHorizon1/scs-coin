//! Loopback HTTP for the devnet miner hand-off.
//!
//! Three routes, one request per connection:
//!
//! - `GET /template` returns a version-1 job file.
//! - `POST /submit` takes the solved header as hex, or a miner stdout that
//!   contains `blob = "..."`.
//! - `GET /tip` reports the tip height and block id.
//!
//! The listener must be a loopback address. This is not a peer-to-peer
//! protocol and not Stratum. How a miner gets work is still open
//! (`docs/mining.md`); this is the devnet's local choice.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::chain::Chain;
use crate::header::HEADER_LEN;

const MAX_HEADER: usize = 8_192;
const MAX_BODY: usize = 4_096;

/// Something that hashes a header. The devnet binary uses RandomX. Tests use
/// a fixed hash so they do not build a RandomX cache.
pub trait HeaderHasher {
    /// Hash an encoded header.
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String>;
}

/// Light-mode RandomX with the private-testnet key.
///
/// The key is the public domain separator `scs-testnet-v1`. There is no
/// mainnet key. Large pages are off.
pub struct RandomXHeaderHasher {
    inner: scs_miner::pow::Hasher,
}

impl RandomXHeaderHasher {
    /// Build a light-mode hasher.
    ///
    /// The JIT is tried first. If the system refuses executable memory, the
    /// interpreter is used. Both produce the same hashes.
    pub fn open() -> Result<Self, scs_miner::pow::PowError> {
        match Self::with_jit(true) {
            Err(scs_miner::pow::PowError::Vm { .. }) => Self::with_jit(false),
            other => other,
        }
    }

    fn with_jit(jit: bool) -> Result<Self, scs_miner::pow::PowError> {
        let options = scs_miner::pow::HasherOptions {
            mode: scs_miner::pow::Mode::Light,
            large_pages: false,
            jit,
        };
        Ok(Self {
            inner: scs_miner::pow::Hasher::new(scs_miner::pow::TESTNET_KEY, options)?,
        })
    }
}

impl HeaderHasher for RandomXHeaderHasher {
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String> {
        self.inner.hash(header).map_err(|err| err.to_string())
    }
}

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
                        Ok((stream, _)) => handle(stream, &mut chain, &mut hasher),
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

fn handle<H: HeaderHasher>(mut stream: TcpStream, chain: &mut Chain, hasher: &mut H) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(err) => {
            let _ = write_response(&mut stream, 400, "Bad Request", &err);
            return;
        }
    };
    let (status, reason, body) = respond(chain, hasher, &request);
    let _ = write_response(&mut stream, status, reason, &body);
}

fn respond<H: HeaderHasher>(
    chain: &mut Chain,
    hasher: &mut H,
    request: &Request,
) -> (u16, &'static str, String) {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/template") => match template(chain) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("POST", "/submit") => match submit(chain, hasher, &request.body) {
            Ok(body) => (200, "OK", body),
            Err(err) => rejected(err),
        },
        ("GET", "/tip") => (
            200,
            "OK",
            format!(
                "height={}\nid={}\nhash_compare={}\n",
                chain.tip_height(),
                scs_miner::hex::encode(&chain.tip_id()),
                chain.hash_compare()
            ),
        ),
        (_, "/template" | "/submit" | "/tip") => (
            405,
            "Method Not Allowed",
            "method not allowed\n".to_string(),
        ),
        _ => (404, "Not Found", "not found\n".to_string()),
    }
}

fn rejected(err: String) -> (u16, &'static str, String) {
    eprintln!("rejected: {err}");
    (400, "Bad Request", format!("rejected\n{err}\n"))
}

fn template(chain: &Chain) -> Result<String, String> {
    let now = unix_now()?;
    let built = chain.template(now).map_err(|err| err.to_string())?;
    built.to_job_toml().map_err(|err| err.to_string())
}

fn submit<H: HeaderHasher>(
    chain: &mut Chain,
    hasher: &mut H,
    body: &[u8],
) -> Result<String, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not utf-8".to_string())?;
    let bytes = parse_submission(text)?;
    let hash = hasher.hash_header(&bytes)?;
    let now = unix_now()?;
    match chain.accept_solved(&bytes, &hash, now) {
        Ok(id) => {
            let height = chain.tip_height();
            eprintln!("accepted height {height}");
            Ok(format!(
                "accepted\nheight={height}\nid={}\n",
                scs_miner::hex::encode(&id)
            ))
        }
        Err(err) => Err(err.to_string()),
    }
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
    let bytes = scs_miner::hex::decode(text).map_err(|err| err.to_string())?;
    if bytes.len() != HEADER_LEN {
        return Err(format!(
            "header is {} bytes; version 1 is {HEADER_LEN}",
            bytes.len()
        ));
    }
    Ok(bytes)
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

fn read_request(stream: &mut TcpStream) -> Result<Request, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if buf.len() > MAX_HEADER {
            return Err("request header is too large".to_string());
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|_| "could not read the request".to_string())?;
        if n == 0 {
            return Err("connection closed before the request".to_string());
        }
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
        }
    }
    let need = if method == "POST" {
        length.ok_or_else(|| "POST needs a content length".to_string())?
    } else {
        length.unwrap_or(0)
    };
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < need {
        let n = stream
            .read(&mut tmp)
            .map_err(|_| "could not read the body".to_string())?;
        if n == 0 {
            return Err("body ended early".to_string());
        }
        let room = need - body.len();
        body.extend_from_slice(&tmp[..n.min(room)]);
    }
    body.truncate(need);
    Ok(Request { method, path, body })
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
    use scs_miner::job::{target_with_bits, Job, TargetRule};
    use std::time::{SystemTime, UNIX_EPOCH};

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
    fn template_submit_and_tip_round_trip() {
        let params =
            ChainParams::devnet_only(TargetRule::BigEndianAtMost, now().saturating_sub(30));
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let addr = server.addr();
        assert!(addr.ip().is_loopback());

        let template = exchange(addr, "GET /template HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(template.starts_with("HTTP/1.1 200"));
        let job = Job::from_toml(body_of(&template)).unwrap();
        assert_eq!(job.rule(), TargetRule::BigEndianAtMost);
        let hex = scs_miner::hex::encode(job.blob());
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
        assert!(body_of(&tip).contains("hash_compare=be-at-most"));

        let again = exchange(addr, &submit);
        assert!(again.starts_with("HTTP/1.1 400"));
        assert!(body_of(&again).starts_with("rejected"));
    }

    #[test]
    fn miner_stdout_is_accepted_as_a_submission() {
        let params =
            ChainParams::devnet_only(TargetRule::LittleEndianAtMost, now().saturating_sub(30));
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([9u8; 32]))
        })
        .unwrap();
        let template = exchange(server.addr(), "GET /template HTTP/1.1\r\n\r\n");
        let job = Job::from_toml(body_of(&template)).unwrap();
        let stdout = format!(
            "found = true\nnonce = 0\nhash = \"{}\"\nblob = \"{}\"\n",
            "ab".repeat(32),
            scs_miner::hex::encode(job.blob())
        );
        let request = format!(
            "POST /submit HTTP/1.1\r\nContent-Length: {}\r\n\r\n{stdout}",
            stdout.len()
        );
        let accepted = exchange(server.addr(), &request);
        assert!(body_of(&accepted).contains("height=1"), "{accepted}");
    }

    #[test]
    fn a_hash_that_misses_the_target_is_rejected() {
        let target = U256::from_be_bytes(target_with_bits(8));
        let params =
            ChainParams::devnet_only(TargetRule::BigEndianAtMost, now().saturating_sub(30))
                .with_genesis_target(target);
        let chain = Chain::open(params).unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0xff; 32]))
        })
        .unwrap();
        let template = exchange(server.addr(), "GET /template HTTP/1.1\r\n\r\n");
        let job = Job::from_toml(body_of(&template)).unwrap();
        let hex = scs_miner::hex::encode(job.blob());
        let request = format!(
            "POST /submit HTTP/1.1\r\nContent-Length: {}\r\n\r\n{hex}",
            hex.len()
        );
        let rejected = exchange(server.addr(), &request);
        assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
        let tip = exchange(server.addr(), "GET /tip HTTP/1.1\r\n\r\n");
        assert!(body_of(&tip).contains("height=0"));
    }

    #[test]
    fn unknown_paths_and_public_binds_are_refused() {
        let chain = Chain::open(ChainParams::devnet_only(
            TargetRule::LittleEndianAtMost,
            1_700_000_000,
        ))
        .unwrap();
        let err = DevnetServer::start("0.0.0.0:9".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let chain = Chain::open(ChainParams::devnet_only(
            TargetRule::LittleEndianAtMost,
            now().saturating_sub(30),
        ))
        .unwrap();
        let server = DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || {
            Ok(FixedHasher([0u8; 32]))
        })
        .unwrap();
        let missing = exchange(server.addr(), "GET /peer HTTP/1.1\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404"));
        let wrong = exchange(
            server.addr(),
            "POST /template HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(wrong.starts_with("HTTP/1.1 405"));
    }
}
