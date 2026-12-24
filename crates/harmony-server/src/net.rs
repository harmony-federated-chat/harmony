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
