//! The QR code a computer shows a phone (`docs/phone-sync.md`): where the
//! computer listens, its device key, and a one-time token both mix into the
//! handshake ([`Invite::session_key`]). Of two kinds ([`InviteKind`]):
//!
//! - **add** (`sshkm:add?…`): a computer with the vault adds the phone to the
//!   user's devices ([`super::session::connect_invited`]);
//! - **join** (`sshkm:join?…`): a computer without a vault gets it from the
//!   phone ([`super::session::connect_joining`]).
//!
//! Each kind has its own prefix, its own key derived from the token and its
//! own handshake: a code of one kind never stands in for the other.
//!
//! The code is a short text, `sshkm:add?v=1&k=…&t=…&p=…&a=…,…` (or `join`):
//!
//! - `v`: the format's version, `1`;
//! - `k`: the computer's device key, 32 bytes, unpadded base64url;
//! - `t`: the token, 16 random bytes, unpadded base64url;
//! - `p`: the port, in decimal;
//! - `a`: one to four of the computer's IPv4 addresses on the local network.
//!
//! [`Invite::parse`] is strict about the format: exactly these fields, each
//! once and in canonical form, addresses that could be another device (no
//! loopback, unspecified, multicast or broadcast address). A code of another
//! version is [`Error::Unsupported`]: the phone's app needs the new version.
//! Whatever else is wrong, the whole code is refused. Which of its addresses
//! the phone may connect to is a question of the phone's networks
//! ([`Invite::reachable`]): only those on its local network
//! ([`on_local_network`]), and none at all if none is. A computer on a VPN
//! names only its addresses on real local networks ([`Invite::new`]), but a
//! phone never connects beyond its own either way.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64ct::{Base64UrlUnpadded, Encoding};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::PeerKey;
use super::net::on_local_network;
use crate::{Error, Result};

/// What a code to add a phone starts with.
pub const PREFIX: &str = "sshkm:add?";
/// What a code to give a computer the vault starts with.
pub const JOIN_PREFIX: &str = "sshkm:join?";
/// The version of the format this app makes and reads.
pub const VERSION: &str = "1";
/// Most addresses a code names.
pub const MAX_ADDRESSES: usize = 4;
/// Bytes of the token.
pub const TOKEN_LEN: usize = 16;
/// Longest code this app reads: what the fields above can take, with room.
const MAX_TEXT: usize = 256;

const PSK_SALT: &[u8] = b"sshkm invite";
const PSK_INFO: &[u8] = b"v1";
const JOIN_PSK_INFO: &[u8] = b"join v1";

/// What a code is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteKind {
    /// A computer with the vault adds the phone to the user's devices.
    Add,
    /// A computer without a vault gets it from the phone.
    Join,
}

impl InviteKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Add => PREFIX,
            Self::Join => JOIN_PREFIX,
        }
    }

    fn psk_info(self) -> &'static [u8] {
        match self {
            Self::Add => PSK_INFO,
            Self::Join => JOIN_PSK_INFO,
        }
    }
}

/// What a computer's QR code says.
pub struct Invite {
    kind: InviteKind,
    key: PeerKey,
    token: Zeroizing<[u8; TOKEN_LEN]>,
    port: u16,
    addresses: Vec<Ipv4Addr>,
}

impl Invite {
    /// A new code of `kind` for the computer with device key `key`,
    /// listening on `port` at `addresses` (the first [`MAX_ADDRESSES`]
    /// different ones on the local network, as `subnets` says, are kept),
    /// with a new random token.
    pub fn new(
        kind: InviteKind,
        key: PeerKey,
        port: u16,
        addresses: &[Ipv4Addr],
        subnets: &[(IpAddr, u8)],
    ) -> Result<Self> {
        if port == 0 {
            return Err(Error::invalid("an invite needs a port"));
        }
        let mut kept: Vec<Ipv4Addr> = Vec::new();
        for address in addresses {
            if kept.len() < MAX_ADDRESSES
                && !kept.contains(address)
                && on_local_network(IpAddr::V4(*address), subnets)
            {
                kept.push(*address);
            }
        }
        if kept.is_empty() {
            return Err(Error::invalid(
                "this computer has no address on the local network",
            ));
        }
        let mut token = Zeroizing::new([0; TOKEN_LEN]);
        OsRng.fill_bytes(token.as_mut());
        Ok(Self {
            kind,
            key,
            token,
            port,
            addresses: kept,
        })
    }

    /// The code as the QR carries it. It holds the token: shown only as the
    /// QR code, never logged.
    pub fn text(&self) -> Zeroizing<String> {
        let addresses: Vec<String> = self.addresses.iter().map(Ipv4Addr::to_string).collect();
        let token = Zeroizing::new(Base64UrlUnpadded::encode_string(self.token.as_ref()));
        Zeroizing::new(format!(
            "{}v={VERSION}&k={}&t={}&p={}&a={}",
            self.kind.prefix(),
            Base64UrlUnpadded::encode_string(self.key.as_bytes()),
            *token,
            self.port,
            addresses.join(","),
        ))
    }

    /// Reads a code a phone scanned, if it is one this app makes.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_TEXT {
            return Err(refused("too long"));
        }
        let (kind, query) = [InviteKind::Add, InviteKind::Join]
            .into_iter()
            .find_map(|kind| Some((kind, text.strip_prefix(kind.prefix())?)))
            .ok_or_else(|| refused("not one"))?;
        let pairs = query
            .split('&')
            .map(|pair| pair.split_once('=').ok_or_else(|| refused("a field")))
            .collect::<Result<Vec<_>>>()?;
        // A code of another version may have other fields: this app needs
        // the new version, whatever else it says.
        match pairs
            .iter()
            .filter(|(name, _)| *name == "v")
            .map(|(_, value)| *value)
            .collect::<Vec<_>>()[..]
        {
            [VERSION] => {}
            [version] if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) => {
                return Err(Error::Unsupported(
                    "a code from another version of the app".into(),
                ));
            }
            _ => return Err(refused("the version")),
        }
        let mut fields: [Option<&str>; 4] = [None; 4];
        for (name, value) in pairs {
            let slot = match name {
                "v" => continue,
                "k" => 0,
                "t" => 1,
                "p" => 2,
                "a" => 3,
                _ => return Err(refused("an unknown field")),
            };
            if fields[slot].replace(value).is_some() {
                return Err(refused("a field twice"));
            }
        }
        let [Some(key), Some(token), Some(port), Some(addresses)] = fields else {
            return Err(refused("a field missing"));
        };
        let key = PeerKey::from_bytes(decode::<32>(key)?.as_ref())?;
        let token = decode::<TOKEN_LEN>(token)?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0 && p.to_string() == port)
            .ok_or_else(|| refused("the port"))?;
        let mut kept: Vec<Ipv4Addr> = Vec::new();
        for address in addresses.split(',') {
            let ip = address
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| ip.to_string() == address)
                .ok_or_else(|| refused("an address"))?;
            if kept.contains(&ip)
                || ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
            {
                return Err(refused("an address"));
            }
            kept.push(ip);
        }
        if kept.len() > MAX_ADDRESSES {
            return Err(refused("too many addresses"));
        }
        Ok(Self {
            kind,
            key,
            token,
            port,
            addresses: kept,
        })
    }

    /// What the code is for.
    pub fn kind(&self) -> InviteKind {
        self.kind
    }

    /// The computer's device key: the phone checks the session's peer is it.
    pub fn key(&self) -> PeerKey {
        self.key
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn addresses(&self) -> &[Ipv4Addr] {
        &self.addresses
    }

    /// Every address the code names, with its port, in the code's order.
    /// A device connects only to those on its own network ([`Self::reachable`]).
    fn socket_addresses(&self) -> Vec<SocketAddr> {
        self.addresses
            .iter()
            .map(|ip| SocketAddr::new(IpAddr::V4(*ip), self.port))
            .collect()
    }

    /// Where a device with these networks (`subnets`, as for
    /// [`on_local_network`]) may connect: the code's addresses on its local
    /// network, in the code's order. None means the computer isn't on this
    /// device's network.
    pub fn reachable(&self, subnets: &[(IpAddr, u8)]) -> Vec<SocketAddr> {
        self.socket_addresses()
            .into_iter()
            .filter(|address| on_local_network(address.ip(), subnets))
            .collect()
    }

    /// The key both sides mix into the handshake: only someone who read the
    /// code completes it. Each kind has its own.
    pub fn session_key(&self) -> Zeroizing<[u8; 32]> {
        let hkdf = Hkdf::<Sha256>::new(Some(PSK_SALT), self.token.as_ref());
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand(self.kind.psk_info(), key.as_mut())
            .unwrap_or_else(|_| unreachable!("32 bytes is a valid length"));
        key
    }

    /// Whether `other` is this code: the same kind, computer, token and place.
    pub fn same(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.key == other.key
            && bool::from(self.token.as_slice().ct_eq(other.token.as_slice()))
            && self.port == other.port
            && self.addresses == other.addresses
    }
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("kind", &self.kind)
            .field("key", &self.key)
            .field("port", &self.port)
            .field("addresses", &self.addresses)
            .finish_non_exhaustive()
    }
}

/// Exactly `N` bytes from their unpadded base64url, written as this app
/// writes them; wiped when dropped (the token is one).
fn decode<const N: usize>(text: &str) -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    let length = Base64UrlUnpadded::decode(text, bytes.as_mut())
        .map_err(|_| refused("base64"))?
        .len();
    let canonical = Zeroizing::new(Base64UrlUnpadded::encode_string(bytes.as_ref()));
    if length != N || *canonical != text {
        return Err(refused("a length"));
    }
    Ok(bytes)
}

fn refused(what: &str) -> Error {
    Error::invalid(format!("not a code this app makes: {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::Identity;

    fn subnets() -> Vec<(IpAddr, u8)> {
        vec![("192.168.1.20".parse().unwrap(), 24)]
    }

    fn invite() -> Invite {
        Invite::new(
            InviteKind::Add,
            Identity::generate().unwrap().public(),
            51234,
            &["192.168.1.24".parse().unwrap(), "10.0.0.5".parse().unwrap()],
            &subnets(),
        )
        .unwrap()
    }

    #[test]
    fn a_code_reads_back_as_made() {
        let made = invite();
        let text = made.text();
        assert!(text.starts_with("sshkm:add?v=1&k="), "{}", *text);
        assert!(text.len() < 150, "{}", text.len());
        let read = Invite::parse(&text).unwrap();
        assert!(read.same(&made));
        assert_eq!(read.key(), made.key());
        assert_eq!(
            read.socket_addresses(),
            [
                "192.168.1.24:51234".parse().unwrap(),
                "10.0.0.5:51234".parse::<SocketAddr>().unwrap()
            ]
        );
        assert_eq!(*read.session_key(), *made.session_key());
        // Each code has a token of its own, so a key of its own.
        assert_ne!(*invite().session_key(), *made.session_key());
        // The token stays out of `Debug`.
        let token = Base64UrlUnpadded::encode_string(made.token.as_ref());
        assert!(!format!("{made:?}").contains(&token));
    }

    #[test]
    fn a_new_code_keeps_only_local_addresses_and_four_at_most() {
        let key = Identity::generate().unwrap().public();
        let all: Vec<Ipv4Addr> = [
            "8.8.8.8",
            "127.0.0.1",
            "192.168.1.2",
            "192.168.1.2",
            "10.0.0.1",
            "10.0.0.2",
            "10.0.0.3",
            "10.0.0.4",
        ]
        .iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
        let made = Invite::new(InviteKind::Add, key, 1, &all, &[]).unwrap();
        assert_eq!(
            made.addresses(),
            ["192.168.1.2", "10.0.0.1", "10.0.0.2", "10.0.0.3"]
                .map(|ip| ip.parse::<Ipv4Addr>().unwrap())
        );
        assert!(Invite::new(InviteKind::Add, key, 1, &["8.8.8.8".parse().unwrap()], &[]).is_err());
        assert!(Invite::new(InviteKind::Add, key, 0, &["10.0.0.1".parse().unwrap()], &[]).is_err());
    }

    #[test]
    fn anything_but_a_code_as_made_is_refused() {
        let text = invite().text();
        let (head, _) = text.split_once("&a=").unwrap();
        let key = Base64UrlUnpadded::encode_string(&[7; 32]);
        let token = Base64UrlUnpadded::encode_string(&[9; 16]);
        let ok = format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192.168.1.24");
        assert!(Invite::parse(&ok).is_ok());
        let refused = [
            String::new(),
            "https://example.com".into(),
            format!("SSHKM:add?v=1&k={key}&t={token}&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192.168.1.24&x=1"),
            format!("sshkm:add?v=1&k={key}&k={key}&t={token}&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a="),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192.168.1.24&"),
            format!("sshkm:add?v=1&k={key}=&t={token}&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}A&t={token}&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}A&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k=&t={token}&p=80&a=192.168.1.24"),
            // Standard base64 and padding aren't how the app writes them.
            format!(
                "sshkm:add?v=1&k={}&t={token}&p=80&a=192.168.1.24",
                base64ct::Base64::encode_string(&[0xfb; 32])
            ),
            format!("sshkm:add?v=1&k={key}&t={token}==&p=80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=0&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=080&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=65536&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=+80&a=192.168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192.168.001.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=example.local"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=fe80::1"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192.168.1.24:22"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=192%2e168.1.24"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=127.0.0.1"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=0.0.0.0"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=255.255.255.255"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=224.0.0.251"),
            format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=10.0.0.1,10.0.0.1"),
            format!(
                "sshkm:add?v=1&k={key}&t={token}&p=80&a=10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5"
            ),
            format!("{head}&a=192.168.1.24{}", ",10.0.0.1".repeat(40)),
        ];
        for text in refused {
            let error = Invite::parse(&text).unwrap_err();
            assert_eq!(error.code(), crate::ErrorCode::InvalidInput, "{text}");
        }
    }

    #[test]
    fn a_phone_connects_only_to_the_addresses_on_its_own_network() {
        let key = Base64UrlUnpadded::encode_string(&[7; 32]);
        let token = Base64UrlUnpadded::encode_string(&[9; 16]);
        // A computer with Tailscale and a public address on another card,
        // and the phone on the Wi-Fi.
        let text = format!(
            "sshkm:add?v=1&k={key}&t={token}&p=80&a=100.101.102.103,8.8.8.8,192.168.1.24,130.89.7.200"
        );
        let code = Invite::parse(&text).unwrap();
        assert_eq!(
            code.reachable(&subnets()),
            ["192.168.1.24:80".parse::<SocketAddr>().unwrap()]
        );
        // A public address only in a network the phone is on.
        assert_eq!(
            code.reachable(&[("130.89.4.17".parse().unwrap(), 22)]),
            ["192.168.1.24:80", "130.89.7.200:80"].map(|a| a.parse::<SocketAddr>().unwrap())
        );
        // None on the phone's network: nowhere to connect.
        let away = format!("sshkm:add?v=1&k={key}&t={token}&p=80&a=100.101.102.103,8.8.8.8");
        assert_eq!(Invite::parse(&away).unwrap().reachable(&subnets()), []);
    }

    #[test]
    fn a_code_of_another_version_needs_the_new_app() {
        for text in ["sshkm:add?v=2&k=x", "sshkm:add?v=2", "sshkm:add?x=1&v=10"] {
            let error = Invite::parse(text).unwrap_err();
            assert_eq!(error.code(), crate::ErrorCode::Unsupported, "{text}");
        }
        for text in [
            "sshkm:add?k=x",
            "sshkm:add?v=1&v=2",
            "sshkm:add?v=",
            "sshkm:add?v=x",
        ] {
            let error = Invite::parse(text).unwrap_err();
            assert_eq!(error.code(), crate::ErrorCode::InvalidInput, "{text}");
        }
    }

    #[test]
    fn a_join_code_is_another_kind_with_a_key_of_its_own() {
        let key = Identity::generate().unwrap().public();
        let join = Invite::new(
            InviteKind::Join,
            key,
            51234,
            &["192.168.1.24".parse().unwrap()],
            &subnets(),
        )
        .unwrap();
        let text = join.text();
        assert!(text.starts_with("sshkm:join?v=1&k="), "{}", *text);
        let read = Invite::parse(&text).unwrap();
        assert_eq!(read.kind(), InviteKind::Join);
        assert!(read.same(&join));
        assert_eq!(*read.session_key(), *join.session_key());

        // The same token in an add code: another kind, another key.
        let as_add = Invite::parse(&text.replacen("sshkm:join?", "sshkm:add?", 1)).unwrap();
        assert_eq!(as_add.kind(), InviteKind::Add);
        assert!(!as_add.same(&join));
        assert_ne!(*as_add.session_key(), *join.session_key());

        // Strict about the kind's prefix as about the rest.
        for bad in ["sshkm:joins?", "sshkm:JOIN?", "sshkm:join"] {
            assert!(
                Invite::parse(&text.replacen("sshkm:join?", bad, 1)).is_err(),
                "{bad}"
            );
        }
    }
}
