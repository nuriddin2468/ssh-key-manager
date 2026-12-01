//! Which addresses are on the local network, for both apps: Nearby connects
//! only to them and takes connections only from them, and a phone connects
//! only to them whatever a QR code names ([`super::invite`]).

use std::net::IpAddr;

/// Whether `ip` is another device on the local network: a private (`10/8`,
/// `172.16/12`, `192.168/16`) or link-local IPv4 address, a unique local
/// (`fc00::/7`) or link-local IPv6 one, or one in a network this device has
/// an address in (`subnets`: each address and the length of its network's
/// prefix), as some networks give out public addresses. Never a loopback,
/// unspecified, multicast or broadcast address, nor anything beyond this
/// device's networks.
pub fn on_local_network(ip: IpAddr, subnets: &[(IpAddr, u8)]) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    match ip {
        IpAddr::V4(v4)
            if v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast() =>
        {
            false
        }
        IpAddr::V6(v6) if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() => false,
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => true,
        IpAddr::V6(v6)
            if v6.segments()[0] & 0xfe00 == 0xfc00 || v6.segments()[0] & 0xffc0 == 0xfe80 =>
        {
            true
        }
        _ => subnets
            .iter()
            .any(|(net, prefix)| same_network(ip, *net, *prefix)),
    }
}

/// Whether `a` and `b` are in one network whose prefix has `prefix` bits.
/// One wider than a `/16` (IPv4) or a `/48` (IPv6) is no local network.
pub fn same_network(a: IpAddr, b: IpAddr, prefix: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) if (16..=32).contains(&prefix) => {
            let mask = u32::MAX << (32 - u32::from(prefix));
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if (48..=128).contains(&prefix) => {
            let mask = u128::MAX << (128 - u32::from(prefix));
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_devices_on_the_local_network_are_reached() {
        let none: [(IpAddr, u8); 0] = [];
        for local in [
            "192.168.1.24",
            "10.0.4.12",
            "172.16.0.9",
            "172.31.255.1",
            "169.254.10.1",
            "fd00::7",
            "fe80::1",
            "::ffff:192.168.1.24",
        ] {
            assert!(on_local_network(ip(local), &none), "{local}");
        }
        for beyond in [
            "8.8.8.8",
            "203.0.113.9",
            "172.32.0.1",
            "100.64.0.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
            // Not another device.
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.251",
            "255.255.255.255",
            "ff02::fb",
        ] {
            assert!(!on_local_network(ip(beyond), &none), "{beyond}");
        }
        // A network with public addresses that this device is on is local
        // too; one wider than a /16 doesn't count.
        let subnets = [(ip("130.89.4.17"), 22), (ip("2001:db8:5::17"), 64)];
        assert!(on_local_network(ip("130.89.7.200"), &subnets));
        assert!(!on_local_network(ip("130.89.8.1"), &subnets));
        assert!(on_local_network(ip("2001:db8:5::99"), &subnets));
        assert!(!on_local_network(ip("2001:db8:6::99"), &subnets));
        assert!(!on_local_network(
            ip("130.1.2.3"),
            &[(ip("130.89.4.17"), 8)]
        ));
        assert!(!on_local_network(ip("127.0.0.2"), &[(ip("127.0.0.1"), 8)]));
    }
}
