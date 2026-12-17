//! Who a devnet peer may bind or dial.
//!
//! **PROVISIONAL B-N16 and B-N22, PQC M2.** Private testnet only. Loopback
//! is the default. RFC 1918 and IPv6 ULA (`fc00::/7`) need
//! `allow_private_lan`. A public address is refused. There is no mainnet
//! port.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Default devnet peer port. **PROVISIONAL B-N22.** Node `n` uses `18340 + n`.
pub const DEFAULT_P2P_PORT: u16 = 18340;

/// How an address is classified for the devnet bind policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrClass {
    /// `127.0.0.0/8` or `::1`.
    Loopback,
    /// RFC 1918, or IPv6 ULA `fc00::/7`.
    PrivateLan,
    /// Anything else, including unspecified and public addresses.
    Public,
}

/// Classify `ip` for **B-N16**.
#[must_use]
pub fn classify_ip(ip: IpAddr) -> AddrClass {
    match ip {
        IpAddr::V4(addr) if addr.is_loopback() => AddrClass::Loopback,
        IpAddr::V6(addr) if addr.is_loopback() => AddrClass::Loopback,
        IpAddr::V4(addr) if is_rfc1918(addr) => AddrClass::PrivateLan,
        IpAddr::V6(addr) if is_ula(addr) => AddrClass::PrivateLan,
        _ => AddrClass::Public,
    }
}

/// Whether a devnet node may bind or connect to `ip`.
///
/// Public addresses are never allowed. Private LAN addresses require
/// `allow_private_lan`. **PROVISIONAL B-N16.**
#[must_use]
pub fn devnet_p2p_may_use(ip: IpAddr, allow_private_lan: bool) -> bool {
    match classify_ip(ip) {
        AddrClass::Loopback => true,
        AddrClass::PrivateLan => allow_private_lan,
        AddrClass::Public => false,
    }
}

fn is_rfc1918(addr: Ipv4Addr) -> bool {
    let [a, b, _, _] = addr.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn is_ula(addr: Ipv6Addr) -> bool {
    addr.octets()[0] & 0xfe == 0xfc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn loopback_private_and_public_are_distinct() {
        assert_eq!(
            classify_ip("127.0.0.1".parse().unwrap()),
            AddrClass::Loopback
        );
        assert_eq!(
            classify_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            AddrClass::Loopback
        );
        assert_eq!(
            classify_ip("10.1.2.3".parse().unwrap()),
            AddrClass::PrivateLan
        );
        assert_eq!(
            classify_ip("172.16.0.1".parse().unwrap()),
            AddrClass::PrivateLan
        );
        assert_eq!(
            classify_ip("192.168.1.1".parse().unwrap()),
            AddrClass::PrivateLan
        );
        assert_eq!(
            classify_ip("fc00::1".parse().unwrap()),
            AddrClass::PrivateLan
        );
        assert_eq!(
            classify_ip("fd12::1".parse().unwrap()),
            AddrClass::PrivateLan
        );
        assert_eq!(classify_ip("8.8.8.8".parse().unwrap()), AddrClass::Public);
        assert_eq!(classify_ip("1.1.1.1".parse().unwrap()), AddrClass::Public);
        assert_eq!(classify_ip("0.0.0.0".parse().unwrap()), AddrClass::Public);
        assert_eq!(
            classify_ip("2001:db8::1".parse().unwrap()),
            AddrClass::Public
        );
        assert!(devnet_p2p_may_use("127.0.0.1".parse().unwrap(), false));
        assert!(!devnet_p2p_may_use("10.0.0.1".parse().unwrap(), false));
        assert!(devnet_p2p_may_use("10.0.0.1".parse().unwrap(), true));
        assert!(!devnet_p2p_may_use("8.8.8.8".parse().unwrap(), true));
        assert!(!devnet_p2p_may_use("2001:db8::1".parse().unwrap(), true));
        assert_eq!(DEFAULT_P2P_PORT, 18340);
    }
}
