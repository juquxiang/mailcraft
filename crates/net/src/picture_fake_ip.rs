// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Opt-in build experiment (#2846): replace a synthetic DNS result, never the
//! public-address policy. Only the original hostname and record type go to DoH.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use super::{Cancel, MAX_LOOKED_UP, Timed, secure, within};
use crate::http::{self, Url};
use crate::{dns, proxy};
use serde_json::Value;

pub(super) fn synthetic(found: &[SocketAddr]) -> bool {
    !found.is_empty()
        && found.len() <= MAX_LOOKED_UP
        && found.iter().all(|a| matches!(a.ip(), IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, _, _])))
}

// Keep literal and local-use names out of the public resolver, even if a
// platform accepts abbreviated or hexadecimal IPv4 spellings as hostnames.
fn domain(host: &str) -> Option<String> {
    let name = dns::domain_name(host)?;
    let (_, last) = name.rsplit_once('.')?;
    if !last.as_bytes().first()?.is_ascii_alphabetic()
        || matches!(last, "localhost" | "local" | "internal" | "lan" | "home" | "arpa" | "onion" | "invalid" | "test")
    {
        return None;
    }
    Some(name)
}

pub(super) fn resolve(picture: &Url, port: u16, deadline: Instant, cancel: &Cancel) -> Option<Vec<SocketAddr>> {
    let name = domain(&picture.host)?;
    let route = proxy::route(&picture.host, port, !picture.secure).ok()??;
    // One fixed service. Do not disclose the name to a second service on failure.
    let resolver = Url::parse(dns::RESOLVERS.first()?).ok()?;
    let via = proxy::route(&resolver.host, 443, false).ok()??;
    if !resolver.secure || !route.same_local_endpoint(&via) {
        return None;
    }
    let until = deadline.min(Instant::now() + dns::LOOKUP_TIMEOUT);
    let mut addresses = Vec::new();
    for (kind, number) in [("A", 1), ("AAAA", 28)] {
        if cancel.is_cancelled() {
            return None;
        }
        let query = http::form(&[("name", &name), ("type", kind)]);
        let mut url = resolver.clone();
        url.path.push('?');
        url.path.push_str(&query);
        let proxy = via.clone();
        let host = url.host.clone();
        let left = until.checked_duration_since(Instant::now())?;
        let tcp = within(left, cancel, move || proxy.named(&host, 443, left))?.ok()?;
        let mut line = secure(Timed { tcp, deadline: until, cancel: cancel.clone() }, &url.host).ok()?;
        let request = http::Request {
            method: "GET",
            headers: &[("Accept", "application/dns-json")],
            body: None,
            patience: until.checked_duration_since(Instant::now())?,
            max_body: 64 * 1024,
        };
        let (reply, _) = http::exchange(&mut line, &url, &request, false).ok()?;
        if reply.status != 200 {
            return None;
        }
        for ip in records(reply.body.as_slice(), &name, number)? {
            addresses.push(SocketAddr::new(ip, port));
        }
    }
    // addresses() checks this entire set before selecting any connection.
    (!addresses.is_empty() && addresses.len() <= MAX_LOOKED_UP).then_some(addresses)
}

/// Follow aliases only within this answer. No additional names are queried.
/// A successful answer without records for one family is normal.
fn records(body: &[u8], name: &str, kind: u64) -> Option<Vec<IpAddr>> {
    let json: Value = serde_json::from_slice(body).ok()?;
    if json.get("Status")?.as_u64()? != dns::NO_ERROR || json.get("TC")?.as_bool()? {
        return None;
    }
    let [question] = json.get("Question")?.as_array()?.as_slice() else { return None };
    let owner = |record: &Value| dns::domain_name(record.get("name")?.as_str()?);
    if owner(question)? != name || question.get("type")?.as_u64()? != kind {
        return None;
    }
    let Some(answer) = json.get("Answer") else { return Some(Vec::new()) };
    let rows = answer.as_array()?;
    if rows.len() > MAX_LOOKED_UP {
        return None;
    }
    let mut expected = name.to_string();
    let mut addresses = Vec::new();
    for row in rows {
        if owner(row)? != expected {
            return None;
        }
        let data = row.get("data")?.as_str()?;
        match row.get("type")?.as_u64()? {
            5 if addresses.is_empty() => expected = dns::domain_name(data)?,
            number if number == kind => {
                let ip: IpAddr = data.parse().ok()?;
                if ip.is_ipv4() != (kind == 1) {
                    return None;
                }
                addresses.push(ip);
            }
            _ => return None,
        }
    }
    Some(addresses)
}

#[cfg(test)]
#[path = "picture_fake_ip_tests.rs"]
mod tests;
