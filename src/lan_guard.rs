use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// Returns true strictly for local / LAN / Wi-Fi / loopback IP addresses.
/// Any routable public internet address is rejected.
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_lan_ipv4(v4),
        IpAddr::V6(v6) => is_lan_ipv6(v6),
    }
}

pub fn is_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local() || ip.is_loopback() || ip.is_unspecified()
}

pub fn is_lan_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_lan_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || is_unique_local || is_link_local
}

/// Ensures a target socket address is strictly LAN-local (never public internet).
pub fn ensure_lan_addr(addr: SocketAddr) -> Result<SocketAddr> {
    if !is_lan_ip(addr.ip()) {
        bail!(
            "refusing non-LAN IP address {} (lanquic is strictly offline Wi-Fi/LAN-only)",
            addr.ip()
        );
    }
    Ok(addr)
}

/// Ensures an already-connected peer IP is LAN-local (rejects unspecified as well).
pub fn ensure_lan_peer_ip(ip: IpAddr) -> Result<()> {
    if ip.is_unspecified() || !is_lan_ip(ip) {
        bail!(
            "refusing non-LAN peer IP {} (lanquic is strictly offline Wi-Fi/LAN-only)",
            ip
        );
    }
    Ok(())
}

/// Detects the primary private IPv4 address used for LAN routes without sending any packets.
pub fn detect_primary_lan_ipv4() -> Option<Ipv4Addr> {
    for probe in ["192.168.1.1:53318", "10.0.0.1:53318", "172.16.0.1:53318"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                    let ip = *local.ip();
                    if is_lan_ipv4(ip) && !ip.is_loopback() && !ip.is_unspecified() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Computes a /24 subnet broadcast guess for a private IPv4 address.
pub fn lan_broadcast_ipv4(local: Ipv4Addr) -> Ipv4Addr {
    let octets = local.octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], 255)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_lan_ip_guard() {
        for allowed in [
            "192.168.1.14",
            "192.168.1.19",
            "10.0.0.5",
            "172.16.12.3",
            "169.254.1.2",
            "127.0.0.1",
            "::1",
            "fe80::1",
            "fd12:3456:789a::1",
            "::ffff:192.168.1.19",
        ] {
            let ip = IpAddr::from_str(allowed).unwrap();
            assert!(is_lan_ip(ip), "expected LAN IP to be allowed: {allowed}");
        }

        for blocked in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "203.0.113.10",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            let ip = IpAddr::from_str(blocked).unwrap();
            assert!(!is_lan_ip(ip), "expected public IP to be blocked: {blocked}");
        }
    }
}
