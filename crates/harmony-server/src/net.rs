// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keeping requests to hosts that other people name away from this machine and its network.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Whether an address is on the public internet: not this machine, a private network,
/// link-local (cloud metadata), shared/CGNAT, unique-local, reserved, multicast or unspecified.
pub(crate) fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            !(ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && o[1] & 0xfe == 18))
        }
        IpAddr::V6(ip) => {
            let seg = ip.segments();
            let v4 = |high: u16, low: u16| {
                public_ip(IpAddr::V4(Ipv4Addr::from(
                    (u32::from(high) << 16) | u32::from(low),
                )))
            };
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(mapped));
            }
            // IPv4-translated (`::ffff:0:a.b.c.d`) and Teredo: both lead to an IPv4 address.
            if seg[..6] == [0, 0, 0, 0, 0xffff, 0] || seg[..2] == [0x2001, 0] {
                return false;
            }
            // Addresses that carry an IPv4 address: NAT64, 6to4 and IPv4-compatible.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return v4(seg[6], seg[7]);
            }
            if seg[0] == 0x2002 {
                return v4(seg[1], seg[2]);
            }
            !(seg[..6] == [0; 6]
                || seg[..3] == [0x64, 0xff9b, 1]
                || ip.is_multicast()
                || seg[0] & 0xfe00 == 0xfc00
                || seg[0] & 0xff80 == 0xfe80)
        }
    }
}

/// A resolver that drops every non-public address. The connection then goes to an address
/// checked here, so a name cannot change its answer after the check.
pub(crate) struct PublicOnly {
    /// Told the name that was refused.
    pub(crate) refused: fn(&str),
}

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let refused = self.refused;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                refused(name.as_str());
                return Err("the host has no public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_may_be_reached() {
        use std::net::IpAddr;
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "::ffff:0:10.0.0.1",
            "2001::4136:e378:8000:63bf",
            "fd00:ec2::254",
            "fec0::1",
            "64:ff9b::a00:1",
            "2002:7f00:1::",
            "::127.0.0.1",
            "::",
        ] {
            assert!(!public_ip(bad.parse::<IpAddr>().unwrap()), "{bad}");
        }
        for good in ["93.184.216.34", "2606:4700::1111"] {
            assert!(public_ip(good.parse::<IpAddr>().unwrap()), "{good}");
        }
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_this_machine_is_refused() {
        use reqwest::dns::Resolve as _;
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        assert!(PublicOnly { refused: |_| {} }.resolve(name).await.is_err());
    }
}
