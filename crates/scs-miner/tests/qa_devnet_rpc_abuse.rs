//! QA (SCS Coin QA, 17 Dec 2026): the real scs-devnet binary against
//! oversized, malformed and slow requests, and timestamp manipulation through
//! POST /submit. Test-only. Private testnet only, loopback only.
//!
//! Each test starts its own node on 127.0.0.1:0 with a RandomX light cache
//! (256 MiB) and kills it on drop, which also runs when an assertion panics.
//! Socket timeouts are short. The server handles one request at a time with a
//! five-second budget, so the slow-client cases take about five seconds each.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A running scs-devnet child process. Killed and reaped on drop.
struct Node {
    child: Child,
    addr: Option<SocketAddr>,
}

impl Node {
    fn start(genesis: u64) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_scs-devnet"))
            .args([
                "--hash-compare",
                "le-at-most",
                "--listen",
                "127.0.0.1:0",
                "--genesis-timestamp",
                &genesis.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn scs-devnet");
        let stdout = child.stdout.take().expect("stdout");
        // The guard exists before any wait, so a failed start still kills it.
        let mut node = Self { child, addr: None };
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Some(addr) = line.strip_prefix("listening ") {
                    let _ = tx.send(addr.to_string());
                }
            }
        });
        let addr = rx
            .recv_timeout(Duration::from_secs(240))
            .expect("scs-devnet did not report a listening address");
        let addr: SocketAddr = addr.parse().expect("socket address");
        assert!(addr.ip().is_loopback(), "bound {addr}");
        node.addr = Some(addr);
        node
    }

    fn addr(&self) -> SocketAddr {
        self.addr.expect("started")
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("write timeout");
    stream
}

/// Send raw bytes and read until the server closes. Write and read errors
/// (a reset after an early refusal) leave whatever was read.
fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = connect(addr);
    let _ = stream.write_all(request);
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn get(addr: SocketAddr, path: &str) -> String {
    exchange(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
    )
}

fn post_bytes(path: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

fn status(response: &str) -> Option<u16> {
    response
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
}

fn assert_tip(addr: SocketAddr, height: u64) {
    let tip = get(addr, "/tip");
    assert_eq!(status(&tip), Some(200), "{tip}");
    assert!(tip.contains(&format!("height={height}\n")), "{tip}");
    assert!(tip.contains("hash_compare=le-at-most"), "{tip}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Case 9. Oversized, malformed and slow requests against the real binary.
/// Every one is refused with the right status, the tip does not move, and
/// the process is still serving afterwards.
#[test]
fn qa_real_devnet_survives_oversized_malformed_and_slow_requests() {
    let mut node = Node::start(unix_now() - 120);
    let a = node.addr();
    assert_tip(a, 0);

    let mut cases: Vec<(&str, Vec<u8>, u16, &str)> = vec![
        (
            "declared body over 4 KiB",
            b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4097\r\n\r\n".to_vec(),
            400,
            "body is too large",
        ),
        (
            "POST with no length",
            b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            400,
            "content length",
        ),
        (
            "two content lengths",
            b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
                .to_vec(),
            400,
            "two content lengths",
        ),
        (
            "negative content length",
            b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -1\r\n\r\n".to_vec(),
            400,
            "bad content length",
        ),
        ("garbage request line", b"GARBAGE\r\n\r\n".to_vec(), 400, ""),
        (
            "unknown HTTP version",
            b"GET /tip HTTP/9.9\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            400,
            "bad request line",
        ),
        (
            "query string",
            b"GET /tip?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            400,
            "bad path",
        ),
        (
            "no Host",
            b"GET /tip HTTP/1.1\r\n\r\n".to_vec(),
            400,
            "host is not loopback",
        ),
        (
            "rebinding Host",
            b"GET /tip HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_vec(),
            400,
            "host is not loopback",
        ),
        (
            "two Host headers",
            b"GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            400,
            "two host headers",
        ),
        (
            "header without a colon",
            b"GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\nnocolon\r\n\r\n".to_vec(),
            400,
            "bad header",
        ),
        (
            "non-UTF-8 header",
            b"GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\nX: \xff\xfe\r\n\r\n".to_vec(),
            400,
            "utf-8",
        ),
        (
            "non-hex submission",
            post_bytes("/submit", "zz".repeat(118).as_bytes()),
            400,
            "hex digit",
        ),
        (
            "odd-length hex",
            post_bytes("/submit", b"abc"),
            400,
            "odd",
        ),
        (
            "short header",
            post_bytes("/submit", "00".repeat(117).as_bytes()),
            400,
            "header is 117 bytes",
        ),
        (
            "non-UTF-8 body",
            post_bytes("/submit", b"\xff\xfe"),
            400,
            "utf-8",
        ),
        (
            "unknown path",
            b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            404,
            "not found",
        ),
        (
            "GET /submit",
            b"GET /submit HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            405,
            "method not allowed",
        ),
        (
            "DELETE /tip",
            b"DELETE /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            405,
            "method not allowed",
        ),
    ];
    let zeros = "00".repeat(118);
    cases.push((
        "all-zero header",
        post_bytes("/submit", zeros.as_bytes()),
        400,
        "rejected",
    ));
    for (name, request, want, needle) in cases {
        let response = exchange(a, &request);
        assert_eq!(status(&response), Some(want), "{name}: {response}");
        assert!(response.contains(needle), "{name}: {response}");
        assert_tip(a, 0);
    }

    // Request header past 8 KiB, never terminated. The server stops reading
    // and refuses; a reset after the refusal is also acceptable.
    let mut big = b"GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ".to_vec();
    big.resize(8_200, b'a');
    let response = exchange(a, &big);
    assert!(
        response.is_empty() || (status(&response) == Some(400) && response.contains("too large")),
        "{response}"
    );
    assert_tip(a, 0);

    // Slow clients: a stalled request line, a stalled body, and a silent
    // connection. Each holds the single request slot for at most the
    // five-second budget; a well-formed request queued behind it is served.
    let stalls: [&[u8]; 3] = [
        b"GET /tip HTTP/1.1\r\n",
        b"POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 236\r\n\r\n0",
        b"",
    ];
    for stall in stalls {
        let mut slow = connect(a);
        slow.write_all(stall).expect("partial write");
        thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        let tip = get(a, "/tip");
        let waited = started.elapsed();
        assert_eq!(status(&tip), Some(200), "{tip}");
        assert!(
            waited < Duration::from_secs(8),
            "a stalled client held the server for {waited:?}"
        );
        slow.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut buf = Vec::new();
        let _ = slow.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.is_empty() || status(&text) == Some(400),
            "stalled client got: {text}"
        );
    }

    assert!(node.alive(), "scs-devnet exited");
    assert_tip(a, 0);
}

/// Case 8 through the real binary. A solved template with its timestamp set
/// to the median time past (genesis here), past the 7,200 s future limit, or
/// zero is refused before RandomX runs; a header with a tampered height is
/// refused; the untouched template is accepted once and a replay is refused.
#[test]
fn qa_real_devnet_refuses_mtp_equal_and_far_future_timestamps_through_submit() {
    let genesis = unix_now() - 120;
    let mut node = Node::start(genesis);
    let a = node.addr();
    let template = get(a, "/template");
    assert_eq!(status(&template), Some(200), "{template}");
    assert!(
        template.contains("target_rule = \"le-at-most\""),
        "{template}"
    );
    let blob = template
        .split("blob = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("blob")
        .to_string();
    let bytes = unhex(&blob);
    assert_eq!(bytes.len(), 118);
    let with = |range: std::ops::Range<usize>, value: u64| {
        let mut b = bytes.clone();
        b[range].copy_from_slice(&value.to_le_bytes());
        hex(&b)
    };

    let response = exchange(a, &post_bytes("/submit", with(42..50, genesis).as_bytes()));
    assert_eq!(status(&response), Some(400), "{response}");
    assert!(
        response.contains("not after the median time past"),
        "{response}"
    );
    let ahead = unix_now() + 7_200 + 3_600;
    let response = exchange(a, &post_bytes("/submit", with(42..50, ahead).as_bytes()));
    assert_eq!(status(&response), Some(400), "{response}");
    assert!(
        response.contains("ahead of the latest acceptable time"),
        "{response}"
    );
    for value in [0, u64::MAX] {
        let response = exchange(a, &post_bytes("/submit", with(42..50, value).as_bytes()));
        assert_eq!(
            status(&response),
            Some(400),
            "timestamp {value}: {response}"
        );
    }
    let response = exchange(a, &post_bytes("/submit", with(2..10, 5).as_bytes()));
    assert_eq!(status(&response), Some(400), "{response}");
    assert_tip(a, 0);

    let response = exchange(a, &post_bytes("/submit", blob.as_bytes()));
    assert_eq!(status(&response), Some(200), "{response}");
    assert!(response.contains("height=1"), "{response}");
    let replay = exchange(a, &post_bytes("/submit", blob.as_bytes()));
    assert_eq!(status(&replay), Some(400), "{replay}");
    assert_tip(a, 1);
    assert!(node.alive(), "scs-devnet exited");
}
