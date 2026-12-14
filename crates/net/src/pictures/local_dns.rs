// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A local proxy can give a name a stand-in address in the benchmark range (Fake-IP).
//! Never connect to it. On the owner's say-so ask the proxy for the actual addresses
//! instead. They go through the same check as the system's answer in [`super::addresses`].

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::{Cancel, MAX_LOOKED_UP, system_lookup, within};
use crate::{dns, http};

pub(super) fn lookup(host: &str, port: u16, patience: Duration, cancel: &Cancel) -> Vec<SocketAddr> {
    let deadline = Instant::now() + patience;
    let found = system_lookup(host, port, patience, cancel);
    let local = std::env::var("MAILCRAFT_PICTURE_DNS_PORT").ok().and_then(|s| s.parse().ok());
    resolve(host, port, found, local, deadline, cancel)
}

fn resolve(host: &str, port: u16, found: Vec<SocketAddr>, local: Option<NonZeroU16>, deadline: Instant, cancel: &Cancel) -> Vec<SocketAddr> {
    let Some(local) = local else { return found };
    // A mixed answer, or one that might have been cut short, must never be replaced.
    if found.is_empty() || found.len() >= MAX_LOOKED_UP || !found.iter().all(|a| matches!(a.ip(), IpAddr::V4(ip) if super::benchmark(ip))) {
        return found;
    }
    let Some(name) = dns::domain_name(host) else { return found };
    if name.parse::<IpAddr>().is_ok() {
        return found;
    }
    let now = Instant::now();
    let deadline = deadline.min(now + dns::LOOKUP_TIMEOUT);
    let left = deadline.saturating_duration_since(now);
    if left.is_zero() || cancel.is_cancelled() {
        return Vec::new();
    }
    let stop = cancel.clone();
    within(left, cancel, move || query(&name, port, local, deadline, &stop)).flatten().unwrap_or_default()
}

/// Mihomo's DNS query API. Only the host name goes to a fixed path on loopback.
/// Both questions must succeed. A private address in either family refuses the lot.
fn query(name: &str, port: u16, local: NonZeroU16, deadline: Instant, cancel: &Cancel) -> Option<Vec<SocketAddr>> {
    let mut addresses = Vec::new();
    for (kind, code) in [("A", 1), ("AAAA", 28)] {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || cancel.is_cancelled() {
            return None;
        }
        let question = http::form(&[("name", name), ("type", kind)]);
        let url = http::Url::parse(&format!("http://127.0.0.1:{local}/dns/query?{question}")).ok()?;
        let reply = http::get(&url, &[("Accept", "application/dns-json")], left).ok()?;
        if reply.status != 200 {
            return None;
        }
        let answer: Value = serde_json::from_slice(reply.body.as_slice()).ok()?;
        if answer.get("Status")?.as_u64()? != dns::NO_ERROR || answer.get("TC")?.as_bool()? {
            return None;
        }
        // No records of this family: Mihomo leaves Answer out.
        let Some(records) = answer.get("Answer") else { continue };
        let records = records.as_array()?;
        if records.len() > MAX_LOOKED_UP {
            return None;
        }
        for record in records {
            let ty = record.get("type")?.as_u64()?;
            if ty == 5 {
                // CNAME: never follow a name from the answer ourselves.
                continue;
            }
            let ip: IpAddr = record.get("data")?.as_str()?.parse().ok()?;
            if ty != code || ip.is_ipv4() != (code == 1) || addresses.len() >= MAX_LOOKED_UP {
                return None;
            }
            addresses.push(SocketAddr::new(ip, port));
        }
    }
    Some(addresses)
}

#[cfg(test)]
#[path = "local_dns_tests.rs"]
mod tests;
