//! Where a request came from, and the gateway's own account of the answers
//! it gave instead of a provider's.
//!
//! The address is the other end of the connection. Behind a reverse proxy
//! that is the proxy, and the sender is whoever the proxy says it forwards
//! for in `X-Forwarded-For`. That header is believed only from a proxy the
//! gateway was told to believe (`trusted_proxies` in the config file) and
//! from this machine itself, which is where Tailscale Serve and a local
//! nginx connect from. Anyone else can write what they like in it, so from
//! anyone else it is ignored.
//!
//! The address is written to the log and nowhere else: nothing is allowed or
//! refused by it.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use http::HeaderMap;

use crate::gateway::Gateway;

/// A network: an address and how many of its leading bits name the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

impl Net {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let shared = |a: u128, b: u128, width: u32| {
            let bits = u32::from(self.bits);
            bits == 0 || (a ^ b) >> (width - bits) == 0
        };
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                shared(u128::from(u32::from(net)), u128::from(u32::from(ip)), 32)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => shared(u128::from(net), u128::from(ip), 128),
            _ => false,
        }
    }
}

impl FromStr for Net {
    type Err = String;

    /// `10.0.0.0/16`, `fd7a:115c:a1e0::/48`, or one address.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (addr, bits) = match text.split_once('/') {
            Some((addr, bits)) => (addr, Some(bits)),
            None => (text, None),
        };
        let addr: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| format!("{text:?} is not an address or a network such as 10.0.0.0/16"))?;
        let addr = addr.to_canonical();
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => width,
            Some(bits) => bits
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|bits| *bits <= width)
                .ok_or_else(|| {
                    format!("{text:?}: the part after the slash must be 0 to {width}")
                })?,
        };
        Ok(Self { addr, bits })
    }
}

/// The address a request came from. Put on the request by [`observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Remote(pub IpAddr);

impl Remote {
    /// As it is logged.
    pub(crate) fn of(req: &Request) -> Option<String> {
        req.extensions()
            .get::<Self>()
            .map(|remote| remote.0.to_string())
    }
}

/// One entry of `X-Forwarded-For`: an address, with or without a port.
fn forwarded_entry(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    entry
        .parse::<IpAddr>()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .or_else(|| {
            // An IPv6 address in brackets and no port.
            entry
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|inner| inner.parse().ok())
        })
        .map(|ip: IpAddr| ip.to_canonical())
}

/// The sender of a request that arrived from `peer`. Each proxy adds the
/// address it received from to the end of `X-Forwarded-For`, so the header
/// is read from its end, and the first address that is not itself a proxy
/// the gateway believes is the sender. What stands before that address was
/// written by the sender, or by someone before it, and is not read.
pub(crate) fn caller(peer: IpAddr, headers: &HeaderMap, trusted: &[Net]) -> IpAddr {
    let believed = |ip: IpAddr| ip.is_loopback() || trusted.iter().any(|net| net.contains(ip));
    let mut caller = peer.to_canonical();
    if !believed(caller) {
        return caller;
    }
    let entries = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));
    for entry in entries.collect::<Vec<_>>().into_iter().rev() {
        // An entry that is no address says nothing, and neither does
        // anything before it.
        let Some(ip) = forwarded_entry(entry) else {
            break;
        };
        caller = ip;
        if !believed(ip) {
            break;
        }
    }
    caller
}

/// Marks an answer the gateway gave itself, with its kind. Only
/// [`crate::proxy::gateway_error`] adds it, so an error passed through from
/// a provider, even from another homebase, is not taken for one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OwnAnswer(pub &'static str);

/// Around every request on the network listener: note where it came from,
/// and count and log an answer the gateway gave itself.
pub(crate) async fn observe(
    State(gateway): State<Arc<Gateway>>,
    mut req: Request,
    next: Next,
) -> Response {
    let remote = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|peer| caller(peer.0.ip(), req.headers(), &gateway.config.trusted_proxies));
    if let Some(remote) = remote {
        req.extensions_mut().insert(Remote(remote));
    }
    let method = req.method().clone();
    // The provider or part of the gateway that was asked for, and no more
    // of the address than that.
    let asked = req
        .uri()
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .chars()
        .take(64)
        .collect::<String>();
    let response = next.run(req).await;
    if let Some(OwnAnswer(kind)) = response.extensions().get::<OwnAnswer>().copied() {
        let status = response.status().as_u16();
        gateway.metrics.own_answer(kind, status);
        tracing::info!(
            kind,
            status,
            method = %method,
            asked = %asked,
            remote = %remote.map_or_else(|| "-".to_owned(), |ip| ip.to_string()),
            "answered without a provider"
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(texts: &[&str]) -> Vec<Net> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn sender(peer: &str, forwarded: &[&str], trusted: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        caller(peer.parse().unwrap(), &headers, &nets(trusted)).to_string()
    }

    #[test]
    fn a_network_holds_the_addresses_that_share_its_leading_bits() {
        let net: Net = "10.1.0.0/16".parse().unwrap();
        assert!(net.contains("10.1.200.7".parse().unwrap()));
        assert!(!net.contains("10.2.0.1".parse().unwrap()));
        // An IPv4 address written as IPv6 is the same address.
        assert!(net.contains("::ffff:10.1.0.9".parse().unwrap()));
        assert!(!net.contains("fd7a::1".parse().unwrap()));

        let one: Net = "192.168.1.4".parse().unwrap();
        assert!(one.contains("192.168.1.4".parse().unwrap()));
        assert!(!one.contains("192.168.1.5".parse().unwrap()));

        let all: Net = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("203.0.113.9".parse().unwrap()));
        assert!(!all.contains("2001:db8::1".parse().unwrap()));

        let v6: Net = "fd7a:115c:a1e0::/48".parse().unwrap();
        assert!(v6.contains("fd7a:115c:a1e0:ab12::1".parse().unwrap()));
        assert!(!v6.contains("fd7a:115c:a1e1::1".parse().unwrap()));

        for wrong in [
            "",
            "10.0.0.0/33",
            "ten/8",
            "10.0.0.0/",
            "fd7a::/129",
            "10.0.0.0/-1",
        ] {
            assert!(wrong.parse::<Net>().is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn the_sender_is_the_other_end_unless_a_believed_proxy_says_otherwise() {
        // Nobody is believed but this machine: the header is ignored.
        assert_eq!(sender("203.0.113.9", &["10.9.9.9"], &[]), "203.0.113.9");
        assert_eq!(sender("203.0.113.9", &[], &[]), "203.0.113.9");

        // This machine is believed: Tailscale Serve and a local proxy
        // connect from it and say who they forward for.
        assert_eq!(sender("127.0.0.1", &["100.64.0.7"], &[]), "100.64.0.7");
        assert_eq!(sender("::1", &["100.64.0.7"], &[]), "100.64.0.7");
        // A program on this machine that says nothing is this machine.
        assert_eq!(sender("127.0.0.1", &[], &[]), "127.0.0.1");

        // A load balancer in a network that is believed.
        let lb = &["10.0.0.0/16"];
        assert_eq!(sender("10.0.3.4", &["198.51.100.20"], lb), "198.51.100.20");
        // What the sender wrote itself stands before what the proxy added,
        // and is not read.
        assert_eq!(
            sender("10.0.3.4", &["1.2.3.4, 198.51.100.20"], lb),
            "198.51.100.20"
        );
        assert_eq!(
            sender("10.0.3.4", &["1.2.3.4", "198.51.100.20"], lb),
            "198.51.100.20"
        );
        // Two believed proxies in a row: the one before them is the sender.
        assert_eq!(
            sender("127.0.0.1", &["198.51.100.20, 10.0.3.4"], lb),
            "198.51.100.20"
        );
        // Every entry is a proxy: the first of them is as far as is known.
        assert_eq!(sender("10.0.3.4", &["10.0.9.9"], lb), "10.0.9.9");
        // An entry that is no address ends the reading.
        assert_eq!(
            sender("10.0.3.4", &["198.51.100.20, unknown"], lb),
            "10.0.3.4"
        );
        assert_eq!(
            sender("10.0.3.4", &["unknown, 198.51.100.20"], lb),
            "198.51.100.20"
        );
        // Ports and brackets are not part of the address.
        assert_eq!(
            sender("10.0.3.4", &["198.51.100.20:4711"], lb),
            "198.51.100.20"
        );
        assert_eq!(
            sender("10.0.3.4", &["[2001:db8::7]:4711"], lb),
            "2001:db8::7"
        );
        assert_eq!(sender("10.0.3.4", &["[2001:db8::7]"], lb), "2001:db8::7");
        // A connection that arrived over IPv6 from an IPv4 address.
        assert_eq!(sender("::ffff:203.0.113.9", &[], &[]), "203.0.113.9");
    }
}
