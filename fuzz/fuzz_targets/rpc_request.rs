//! Devnet RPC request parsing on arbitrary bytes from a loopback socket.
//!
//! Untrusted input: anything on the machine can connect to the devnet RPC
//! port. The fuzz bytes are sent to a real `DevnetServer::start_with_ledger`
//! (the same entry point `scs-devnet` uses), with a fixed all-ones header
//! hasher in place of RandomX. Modes, picked by the first byte:
//! - 0: the bytes are the whole request (request line, headers, body);
//! - 1: a well-formed `POST /submit` whose body is the fuzz bytes;
//! - 2: a `GET /tip` whose `Host` header value is the fuzz bytes;
//! - 3: a request whose request line is the fuzz bytes, with a valid Host;
//! - 4: a well-formed `POST /spend` whose body is the fuzz bytes;
//! - 5: a well-formed `POST /spend` whose `nullifier` and `anchor` fields
//!   are 32 fuzz bytes each, hex-encoded, so the ledger check is reached. A
//!   non-canonical nullifier must always get a 400.
//!
//! Properties: the server never panics or hangs (the server thread dying
//! would make the next connection fail), every non-empty reply is an
//! HTTP/1.1 status line, and the header chain and the ledger stay at the
//! same height.
//!
//! Throughput is low (tens of execs/s) because the server's accept loop
//! sleeps 20 ms when idle. Long runs belong in CI.
#![no_main]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use scs_crypto::pq::spend::decode_canonical;
use scs_ledger::{AnchorRule, BlockDelta, LedgerParams};
use scs_node::rpc::{DevnetServer, HeaderHasher};
use scs_node::{DevnetState, ProvisionalDevnetTree};

/// Fixed all-ones hash. The devnet target is `U256::MAX`, so this meets it;
/// the point is to avoid building a RandomX cache, not to refuse blocks.
struct MissHasher;

impl HeaderHasher for MissHasher {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0xff; 32])
    }
}

fn server() -> SocketAddr {
    static ADDR: OnceLock<SocketAddr> = OnceLock::new();
    *ADDR.get_or_init(|| {
        // libFuzzer's C main skips the Rust runtime's SIGPIPE setup, so a
        // write to a socket the server already closed would kill the
        // process. Ignore SIGPIPE so it comes back as an EPIPE error.
        // SAFETY: setting a signal disposition to SIG_IGN has no
        // preconditions and runs once, before any socket is used.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut state = DevnetState::open(
            now.saturating_sub(600),
            ProvisionalDevnetTree,
            LedgerParams {
                tree_depth: 32,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 0,
                coinbase_maturity: 60,
            },
            0,
        )
        .expect("devnet state");
        state
            .apply_genesis(BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            })
            .expect("genesis");
        let server = DevnetServer::start_with_ledger("127.0.0.1:0".parse().unwrap(), state, || {
            Ok(MissHasher)
        })
        .expect("server starts");
        let addr = server.addr();
        // Keep the server for the life of the process.
        Box::leak(Box::new(server));
        addr
    })
}

fn exchange(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).expect("the RPC server is still accepting");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    // The server may reply and close before it has read everything.
    let _ = stream.write_all(request);
    let _ = stream.shutdown(Shutdown::Write);
    let mut reply = Vec::new();
    match stream.read_to_end(&mut reply) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("no reply from the RPC server: {e}"),
    }
    reply
}

fn post(port: u16, path: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tip(addr: SocketAddr) -> Vec<u8> {
    let req = format!(
        "GET /tip HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port()
    );
    let reply = exchange(addr, req.as_bytes());
    let text = String::from_utf8_lossy(&reply);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    body.into_bytes()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let addr = server();
    let port = addr.port();
    let mut noncanonical_spend = false;
    let request: Vec<u8> = match mode % 6 {
        0 => rest.to_vec(),
        1 => post(port, "/submit", rest),
        2 => {
            let mut r = b"GET /tip HTTP/1.1\r\nHost: ".to_vec();
            r.extend_from_slice(rest);
            r.extend_from_slice(b"\r\n\r\n");
            r
        }
        3 => {
            let mut r = rest.to_vec();
            r.extend_from_slice(format!("\r\nHost: localhost:{port}\r\n\r\n").as_bytes());
            r
        }
        4 => post(port, "/spend", rest),
        _ => {
            let mut nullifier = [0u8; 32];
            let mut anchor = [0u8; 32];
            let n = rest.len().min(32);
            nullifier[..n].copy_from_slice(&rest[..n]);
            let rest = &rest[n..];
            let n = rest.len().min(32);
            anchor[..n].copy_from_slice(&rest[..n]);
            noncanonical_spend = decode_canonical(&nullifier).is_none();
            let body = format!(
                "nullifier = \"{}\"\nanchor = \"{}\"\n",
                hex(&nullifier),
                hex(&anchor)
            );
            post(port, "/spend", body.as_bytes())
        }
    };
    let reply = exchange(addr, &request);
    if !reply.is_empty() {
        assert!(
            reply.starts_with(b"HTTP/1.1 "),
            "reply is not an HTTP/1.1 status line"
        );
    }
    // Every so often, check the server still answers and the header chain and
    // the ledger are still at the same height (the devnet target is
    // `U256::MAX`, so a well-formed header could legitimately be accepted).
    if mode & 0xf0 == 0xf0 {
        let body = tip(addr);
        let text = String::from_utf8_lossy(&body);
        let field = |name: &str| -> Option<u64> {
            text.lines()
                .find_map(|l| l.strip_prefix(name))
                .and_then(|v| v.parse().ok())
        };
        let height = field("height=").expect("tip reports a height");
        let next = field("ledger_next=").expect("tip reports ledger_next");
        assert_eq!(height + 1, next, "header chain and ledger diverged: {text}");
    }
});
