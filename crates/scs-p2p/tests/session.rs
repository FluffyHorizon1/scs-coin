//! PQC M2 peer sessions. Private testnet only.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

use scs_p2p::{Node, P2pConfig, P2pError};

fn config(genesis: [u8; 32]) -> P2pConfig {
    let mut config = P2pConfig::devnet(0, genesis).expect("config");
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.ping_interval = Duration::from_millis(80);
    config.read_idle = Duration::from_millis(400);
    config.write_timeout = Duration::from_millis(300);
    config.handshake_timeout = Duration::from_secs(2);
    config.reconnect_base = Duration::from_millis(30);
    config.workers = 2;
    config.inbound_cap = 8;
    config
}

fn wait_for(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    false
}

#[test]
fn two_loopback_nodes_complete_a_handshake() {
    let genesis = [9u8; 32];
    let left = Node::start(config(genesis)).unwrap();
    let mut right_config = config(genesis);
    right_config.peers = vec![left.local_addr()];
    let right = Node::start(right_config).unwrap();
    assert!(
        wait_for(|| right.peers().iter().any(|peer| peer.state == "ready")),
        "right peers: {:?}",
        right.peers()
    );
    assert!(
        wait_for(|| left.peers().iter().any(|peer| peer.state == "ready")),
        "left peers: {:?} disconnects {:?}",
        left.peers(),
        left.disconnects()
    );
}

#[test]
fn a_different_genesis_is_disconnected_with_a_reason() {
    let left = Node::start(config([1u8; 32])).unwrap();
    let mut right_config = config([2u8; 32]);
    right_config.peers = vec![left.local_addr()];
    let right = Node::start(right_config).unwrap();
    assert!(
        wait_for(|| {
            left.disconnects()
                .iter()
                .chain(right.disconnects().iter())
                .any(|row| row.reason == "genesis_id")
        }),
        "left {:?} right {:?}",
        left.disconnects(),
        right.disconnects()
    );
}

#[test]
fn a_node_refuses_to_connect_to_itself() {
    let node = Node::start(config([4u8; 32])).unwrap();
    node.dial(node.local_addr()).unwrap();
    assert!(
        wait_for(|| node.disconnects().iter().any(|row| row.reason == "self")),
        "{:?}",
        node.disconnects()
    );
}

#[test]
fn public_and_lan_addresses_are_refused_at_config_and_at_dial() {
    let mut public = config([1u8; 32]);
    public.listen = "8.8.8.8:18340".parse().unwrap();
    assert!(matches!(public.check(), Err(P2pError::Address(_))));
    let mut lan = config([1u8; 32]);
    lan.peers = vec!["10.1.2.3:18340".parse().unwrap()];
    assert!(matches!(lan.check(), Err(P2pError::Address(_))));
    lan.allow_private_lan = true;
    assert!(lan.check().is_ok());
    lan.peers = vec!["8.8.8.8:18340".parse().unwrap()];
    assert!(matches!(lan.check(), Err(P2pError::Address(_))));
    let node = Node::start(config([1u8; 32])).unwrap();
    assert!(matches!(
        node.dial("1.2.3.4:18340".parse().unwrap()),
        Err(P2pError::Address(_))
    ));
    assert!(matches!(
        node.dial("192.168.0.1:18340".parse().unwrap()),
        Err(P2pError::Address(_))
    ));
}

#[test]
fn the_inbound_cap_drops_the_extra_connection() {
    let mut config = config([6u8; 32]);
    config.inbound_cap = 1;
    let node = Node::start(config).unwrap();
    let mut first = TcpStream::connect(node.local_addr()).unwrap();
    thread::sleep(Duration::from_millis(50));
    let mut second = TcpStream::connect(node.local_addr()).unwrap();
    second
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = [0u8; 8];
    let _ = second.read(&mut buf);
    assert!(
        wait_for(|| {
            node.disconnects()
                .iter()
                .any(|row| row.reason == "inbound cap")
        }),
        "{:?}",
        node.disconnects()
    );
    let _ = first.write_all(b"");
}

fn read_some(stream: &mut TcpStream) -> Vec<u8> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).expect("peer bytes");
    buf[..n].to_vec()
}

fn write_frame(stream: &mut TcpStream, kind: u8, payload: &[u8]) {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"SCTN");
    frame.push(kind);
    frame.extend_from_slice(&(u32::try_from(payload.len()).unwrap()).to_le_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).unwrap();
}

#[test]
fn a_peer_that_stops_reading_is_dropped_while_another_still_pings() {
    let genesis = [8u8; 32];
    let mut slow_config = config(genesis);
    slow_config.write_timeout = Duration::from_millis(250);
    slow_config.ping_interval = Duration::from_millis(100);
    let left = Node::start(slow_config).unwrap();
    let mut right_config = config(genesis);
    right_config.peers = vec![left.local_addr()];
    right_config.ping_interval = Duration::from_millis(40);
    right_config.read_idle = Duration::from_secs(2);
    let right = Node::start(right_config).unwrap();
    assert!(wait_for(|| {
        left.peers().iter().any(|peer| peer.state == "ready")
            && right.peers().iter().any(|peer| peer.state == "ready")
    }));

    let std_stream = TcpStream::connect(left.local_addr()).unwrap();
    let socket = socket2::Socket::from(std_stream.try_clone().unwrap());
    let _ = socket.set_recv_buffer_size(1024);
    let mut slow = std_stream;
    let incoming = read_some(&mut slow);
    assert!(incoming.windows(4).any(|word| word == b"SCTN"));
    let mut version = Vec::new();
    version.extend_from_slice(b"SCTN");
    version.push(b"scs-testnet-1".len() as u8);
    version.extend_from_slice(b"scs-testnet-1");
    version.extend_from_slice(&1u16.to_le_bytes());
    version.extend_from_slice(&genesis);
    version.extend_from_slice(&0u64.to_le_bytes());
    version.extend_from_slice(&[0u8; 32]);
    version.extend_from_slice(&99u64.to_le_bytes());
    version.extend_from_slice(&[0u8; 32]);
    write_frame(&mut slow, 1, &version);
    let _ack = read_some(&mut slow);
    write_frame(&mut slow, 2, &[]);
    assert!(
        wait_for(|| left.peers().len() >= 2),
        "peers {:?}",
        left.peers()
    );
    let slow_addr = slow.local_addr().unwrap().to_string();
    // Larger than the kernel's TCP window, so the write waits on a peer
    // that has stopped reading.
    // Under the frame cap, with a 1 KiB receive buffer, so the write blocks
    // on a peer that has stopped reading.
    left.send_block_to(&slow_addr, vec![0xab; 3 * 1024 * 1024]);
    assert!(
        wait_for(|| {
            left.disconnects()
                .iter()
                .any(|row| row.reason == "write timeout")
        }),
        "disconnects {:?} peers {:?} slow {}",
        left.disconnects(),
        left.peers(),
        slow_addr
    );
    assert!(
        right.peers().iter().any(|peer| peer.state == "ready"),
        "the other peer should still be up: {:?}",
        right.peers()
    );
    let _ = slow;
}

fn handshake(stream: &mut TcpStream, genesis: [u8; 32]) {
    let _ = read_some(stream);
    let mut version = Vec::new();
    version.extend_from_slice(b"SCTN");
    version.push(b"scs-testnet-1".len() as u8);
    version.extend_from_slice(b"scs-testnet-1");
    version.extend_from_slice(&1u16.to_le_bytes());
    version.extend_from_slice(&genesis);
    version.extend_from_slice(&1u64.to_le_bytes());
    version.extend_from_slice(&[0u8; 32]);
    version.extend_from_slice(&7u64.to_le_bytes());
    version.extend_from_slice(&[0u8; 32]);
    write_frame(stream, 1, &version);
    let _ = read_some(stream);
    write_frame(stream, 2, &[]);
}

#[test]
fn a_silent_peer_after_handshake_is_dropped() {
    let genesis = [3u8; 32];
    let mut cfg = config(genesis);
    cfg.read_idle = Duration::from_millis(200);
    cfg.ping_interval = Duration::from_millis(40);
    let node = Node::start(cfg).unwrap();
    let mut stream = TcpStream::connect(node.local_addr()).unwrap();
    handshake(&mut stream, genesis);
    assert!(
        wait_for(|| node.peers().iter().any(|peer| peer.state == "ready")),
        "peers {:?}",
        node.peers()
    );
    assert!(
        wait_for(|| {
            node.disconnects()
                .iter()
                .any(|row| row.reason == "idle read")
        }),
        "disconnects {:?}",
        node.disconnects()
    );
}

#[test]
fn the_default_ping_is_shorter_than_idle_and_quiet_peers_stay_up() {
    let defaults = P2pConfig::devnet(0, [9; 32]).expect("config");
    assert!(defaults.ping_interval < defaults.read_idle);
    assert!(defaults.check().is_ok());
    let mut refused = defaults.clone();
    refused.listen = "127.0.0.1:0".parse().unwrap();
    refused.ping_interval = refused.read_idle;
    assert!(matches!(refused.check(), Err(P2pError::PingIdle)));

    let genesis = [9u8; 32];
    let mut left_cfg = P2pConfig::devnet(0, genesis).expect("config");
    left_cfg.listen = "127.0.0.1:0".parse().unwrap();
    left_cfg.read_idle = Duration::from_millis(600);
    left_cfg.ping_interval = Duration::from_millis(200);
    left_cfg.workers = 2;
    let left = Node::start(left_cfg).unwrap();
    let mut right_cfg = P2pConfig::devnet(1, genesis).expect("config");
    right_cfg.listen = "127.0.0.1:0".parse().unwrap();
    right_cfg.peers = vec![left.local_addr()];
    right_cfg.read_idle = Duration::from_millis(600);
    right_cfg.ping_interval = Duration::from_millis(200);
    right_cfg.workers = 2;
    right_cfg.reconnect_base = Duration::from_millis(50);
    let right = Node::start(right_cfg).unwrap();
    assert!(
        wait_for(|| left.peers().iter().any(|peer| peer.state == "ready")),
        "left {:?}",
        left.peers()
    );
    thread::sleep(Duration::from_millis(1_500));
    assert!(
        left.disconnects()
            .iter()
            .all(|row| row.reason != "idle read")
            && right
                .disconnects()
                .iter()
                .all(|row| row.reason != "idle read"),
        "left {:?} right {:?}",
        left.disconnects(),
        right.disconnects()
    );
    assert!(left.peers().iter().any(|peer| peer.state == "ready"));
}

#[test]
fn a_block_over_one_mib_is_not_a_rate_disconnect() {
    let genesis = [5u8; 32];
    let mut cfg = config(genesis);
    cfg.read_idle = Duration::from_secs(2);
    cfg.ping_interval = Duration::from_millis(200);
    let node = Node::start(cfg).unwrap();
    let mut stream = TcpStream::connect(node.local_addr()).unwrap();
    handshake(&mut stream, genesis);
    assert!(wait_for(|| node.peers().len() == 1));
    write_frame(&mut stream, 8, &vec![0u8; 2 * 1024 * 1024]);
    thread::sleep(Duration::from_millis(300));
    assert!(
        node.disconnects().iter().all(|row| row.reason != "rate"),
        "disconnects {:?}",
        node.disconnects()
    );
}

#[test]
fn disconnect_notes_stay_within_256() {
    let genesis = [6u8; 32];
    let mut cfg = config(genesis);
    cfg.inbound_cap = 1;
    cfg.handshake_timeout = Duration::from_millis(200);
    let node = Node::start(cfg).unwrap();
    for _ in 0..300 {
        if let Ok(mut stream) = TcpStream::connect(node.local_addr()) {
            let _ = stream.write_all(b"nope");
        }
    }
    assert!(
        wait_for(|| node.disconnects().len() >= 200),
        "only {:?}",
        node.disconnects().len()
    );
    assert!(node.disconnects().len() <= 256);
}

#[test]
fn an_oversize_pre_handshake_frame_is_rejected() {
    let genesis = [7u8; 32];
    let node = Node::start(config(genesis)).unwrap();
    let mut stream = TcpStream::connect(node.local_addr()).unwrap();
    write_frame(&mut stream, 1, &vec![0u8; 64 * 1024]);
    assert!(
        wait_for(|| node.disconnects().iter().any(|row| row.reason == "frame")),
        "disconnects {:?}",
        node.disconnects()
    );
    assert!(node.peers().is_empty());
}
