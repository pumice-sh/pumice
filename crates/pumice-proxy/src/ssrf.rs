use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classification explaining why an IP address is considered non-public / forbidden for outbound
/// sandbox egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ForbiddenIpReason {
    /// Loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback).
    Loopback,
    /// RFC 1918 private IPv4 (`10/8`, `172.16/12`, `192.168/16`) or IPv6 ULA (`fc00::/7`).
    PrivateNetwork,
    /// Link-local or cloud metadata range (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`).
    LinkLocalOrMetadata,
    /// Shared address space / CGNAT (`100.64.0.0/10`, including Alibaba Cloud IMDS
    /// `100.100.100.200`).
    SharedCgnat,
    /// Unspecified / "this network" address (`0.0.0.0/8`, `::`).
    Unspecified,
    /// Limited broadcast address (`255.255.255.255`).
    Broadcast,
    /// Multicast address (`224.0.0.0/4`, `ff00::/8`).
    Multicast,
    /// Reserved, benchmarking, documentation, discard, Teredo, or local NAT64 range.
    ReservedOrDocumentation,
}

impl fmt::Display for ForbiddenIpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Loopback => "loopback address",
            Self::PrivateNetwork => "private network address",
            Self::LinkLocalOrMetadata => "link-local or cloud metadata address",
            Self::SharedCgnat => "shared CGNAT address space",
            Self::Unspecified => "unspecified network address",
            Self::Broadcast => "broadcast address",
            Self::Multicast => "multicast address",
            Self::ReservedOrDocumentation => "reserved or documentation address",
        };
        f.write_str(label)
    }
}

#[must_use]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[must_use]
pub(crate) fn is_loopback_canonical(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_ipv4_cloud_metadata(v4: Ipv4Addr) -> bool {
    v4 == Ipv4Addr::new(169, 254, 169, 254)
        || v4 == Ipv4Addr::new(169, 254, 170, 2)
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

fn extract_embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = ip.segments();
    if seg[0..6] == [0, 0, 0, 0, 0, 0] && !ip.is_unspecified() && !ip.is_loopback() {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[6])) << 16) | u32::from(seg[7]),
        ));
    }
    if seg[0..6] == [0, 0, 0, 0, 0xffff, 0] || seg[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[6])) << 16) | u32::from(seg[7]),
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[1])) << 16) | u32::from(seg[2]),
        ));
    }
    None
}

#[must_use]
pub(crate) fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_ipv4_cloud_metadata(v4),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || extract_embedded_ipv4(v6).is_some_and(is_ipv4_cloud_metadata)
        }
    }
}

/// Inspect an [`IpAddr`] and return `Some(reason)` if it falls into any private, loopback,
/// link-local, metadata, multicast, or otherwise non-globally-routable range.
///
/// Returns `None` only for globally routable unicast addresses.
#[must_use]
pub fn classify_forbidden_ip(ip: IpAddr) -> Option<ForbiddenIpReason> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<ForbiddenIpReason> {
    let [a, b, c, _d] = ip.octets();

    if a == 0 {
        return Some(ForbiddenIpReason::Unspecified);
    }
    if a == 127 {
        return Some(ForbiddenIpReason::Loopback);
    }
    if a == 169 && b == 254 {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return Some(ForbiddenIpReason::PrivateNetwork);
    }
    if a == 100 && (64..=127).contains(&b) {
        return Some(ForbiddenIpReason::SharedCgnat);
    }
    if ip.is_broadcast() {
        return Some(ForbiddenIpReason::Broadcast);
    }
    if ip.is_multicast() {
        return Some(ForbiddenIpReason::Multicast);
    }
    if (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
    {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    None
}

fn classify_v6(ip: Ipv6Addr) -> Option<ForbiddenIpReason> {
    if ip.is_unspecified() {
        return Some(ForbiddenIpReason::Unspecified);
    }
    if ip.is_loopback() {
        return Some(ForbiddenIpReason::Loopback);
    }
    if ip.is_multicast() {
        return Some(ForbiddenIpReason::Multicast);
    }

    if is_cloud_metadata_ip(IpAddr::V6(ip)) {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }

    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }

    let seg = ip.segments();

    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded).or(Some(ForbiddenIpReason::ReservedOrDocumentation));
    }

    if seg[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded).or(Some(ForbiddenIpReason::ReservedOrDocumentation));
    }

    if seg[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded);
    }

    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::from(((u32::from(seg[1])) << 16) | u32::from(seg[2]));
        if let Some(reason) = classify_v4(embedded) {
            return Some(reason);
        }
    }

    if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }

    if (seg[0] & 0xfe00) == 0xfc00 {
        return Some(ForbiddenIpReason::PrivateNetwork);
    }

    if seg[0..4] == [0x0100, 0, 0, 0] {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    if seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] == 0x0000) {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    if (seg[0] & 0xe000) != 0x2000 {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).expect("valid test IP literal")
    }

    #[test]
    fn public_ips_are_allowed() {
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "140.82.121.4",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2606:4700:4700::1111",
        ] {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                None,
                "public IP {addr} should be allowed"
            );
        }
    }

    #[test]
    fn ipv4_private_loopback_metadata_and_reserved_are_blocked() {
        let cases = [
            ("0.0.0.0", ForbiddenIpReason::Unspecified),
            ("0.1.2.3", ForbiddenIpReason::Unspecified),
            ("127.0.0.1", ForbiddenIpReason::Loopback),
            ("127.255.255.254", ForbiddenIpReason::Loopback),
            ("10.0.0.1", ForbiddenIpReason::PrivateNetwork),
            ("172.16.0.1", ForbiddenIpReason::PrivateNetwork),
            ("172.31.255.254", ForbiddenIpReason::PrivateNetwork),
            ("192.168.1.1", ForbiddenIpReason::PrivateNetwork),
            ("169.254.169.254", ForbiddenIpReason::LinkLocalOrMetadata),
            ("169.254.0.1", ForbiddenIpReason::LinkLocalOrMetadata),
            ("100.64.0.1", ForbiddenIpReason::SharedCgnat),
            ("100.100.100.200", ForbiddenIpReason::SharedCgnat),
            ("224.0.0.1", ForbiddenIpReason::Multicast),
            ("255.255.255.255", ForbiddenIpReason::Broadcast),
            ("192.0.2.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("198.18.0.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("198.51.100.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("203.0.113.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("240.0.0.1", ForbiddenIpReason::ReservedOrDocumentation),
        ];

        for (addr, expected) in cases {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                Some(expected),
                "IPv4 address {addr}"
            );
        }

        assert_eq!(classify_forbidden_ip(ip("172.15.255.255")), None);
        assert_eq!(classify_forbidden_ip(ip("172.32.0.1")), None);
        assert_eq!(classify_forbidden_ip(ip("100.63.255.255")), None);
        assert_eq!(classify_forbidden_ip(ip("100.128.0.1")), None);
    }

    #[test]
    fn ipv6_and_embedded_ipv4_evasion_vectors_are_blocked() {
        let cases = [
            ("::", ForbiddenIpReason::Unspecified),
            ("::1", ForbiddenIpReason::Loopback),
            ("fe80::1", ForbiddenIpReason::LinkLocalOrMetadata),
            ("fc00::1", ForbiddenIpReason::PrivateNetwork),
            ("fd12:3456:789a::1", ForbiddenIpReason::PrivateNetwork),
            ("fd00:ec2::254", ForbiddenIpReason::LinkLocalOrMetadata),
            ("ff02::1", ForbiddenIpReason::Multicast),
            ("2001:db8::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("2001::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("100::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("::ffff:127.0.0.1", ForbiddenIpReason::Loopback),
            ("::ffff:10.0.0.1", ForbiddenIpReason::PrivateNetwork),
            (
                "::ffff:169.254.169.254",
                ForbiddenIpReason::LinkLocalOrMetadata,
            ),
            ("64:ff9b::127.0.0.1", ForbiddenIpReason::Loopback),
            (
                "64:ff9b::169.254.169.254",
                ForbiddenIpReason::LinkLocalOrMetadata,
            ),
            ("64:ff9b:1::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("2002:7f00:0001::1", ForbiddenIpReason::Loopback),
            ("2002:a9fe:a9fe::1", ForbiddenIpReason::LinkLocalOrMetadata),
            ("::127.0.0.1", ForbiddenIpReason::Loopback),
        ];

        for (addr, expected) in cases {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                Some(expected),
                "IPv6 address {addr}"
            );
        }

        assert_eq!(
            canonicalize_ip(IpAddr::V6(Ipv6Addr::new(
                0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
            ))),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(is_loopback_canonical(ip("::ffff:127.0.0.1")));
        assert!(is_cloud_metadata_ip(ip("::ffff:169.254.169.254")));
        assert!(is_cloud_metadata_ip(ip("fd00:ec2::254")));
    }
}
