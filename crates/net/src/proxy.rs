// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A tunnel through an HTTP proxy (#1407). Only the connection changes. TLS, the
//! server name and any STARTTLS exchange belong to the caller, just as for direct TCP.
//! A public-only request always names a checked IP in CONNECT, never a name for
//! the proxy to look up again.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use mailcraft_i18n::said;

use crate::{NetError, transport};

#[cfg(any(windows, test))]
#[path = "proxy_windows.rs"]
mod windows;

#[derive(Clone)]
pub(crate) struct Proxy {
    host: String,
    port: u16,
}

// Read once. In particular the route cannot change underneath a pooled connection.
// Never keep an invalid value (it may contain a password), show it or log it.
struct Settings {
    http: Result<Option<Proxy>, ()>,
    https: Result<Option<Proxy>, ()>,
    except: String,
    #[cfg(any(windows, test))]
    system: Result<Option<windows::Manual>, ()>,
}

impl Settings {
    fn read(get: impl Fn(&str) -> Option<String>) -> Self {
        let value = |key: &str| get(key).or_else(|| get(&key.to_ascii_uppercase())).filter(|s| !s.trim().is_empty());
        let all = value("all_proxy");
        let read = |key| value(key).as_ref().or(all.as_ref()).map(|s| Proxy::parse(s.trim())).transpose();
        Self {
            http: read("http_proxy"),
            https: read("https_proxy"),
            except: value("no_proxy").unwrap_or_default(),
            #[cfg(any(windows, test))]
            system: Ok(None),
        }
    }

    #[cfg(any(windows, test))]
    fn with_system(mut self, read: impl FnOnce() -> Result<Option<windows::Manual>, ()>) -> Self {
        if matches!(self.http, Ok(None)) || matches!(self.https, Ok(None)) {
            self.system = read();
        }
        self
    }

    fn route(&self, host: &str, port: u16, plain_http: bool) -> Result<Option<Proxy>, NetError> {
        if transport::is_loopback(host) || self.except.split(',').any(|rule| excludes(rule.trim(), host, port)) {
            return Ok(None);
        }
        let chosen = if plain_http { &self.http } else { &self.https };
        let invalid = |_: &()| NetError::Config(said!("Check the proxy settings. Use an HTTP proxy without a user name or password."));
        #[cfg(any(windows, test))]
        if matches!(chosen, Ok(None))
            && let Some(system) = self.system.as_ref().map_err(invalid)?
        {
            return Ok(system.route(host, port, plain_http));
        }
        chosen.as_ref().cloned().map_err(invalid)
    }
}

#[cfg(test)]
pub(crate) use tests::route;

#[cfg(not(test))]
pub(crate) fn route(host: &str, port: u16, plain_http: bool) -> Result<Option<Proxy>, NetError> {
    use std::sync::OnceLock;
    static SETTINGS: OnceLock<Settings> = OnceLock::new();
    SETTINGS
        .get_or_init(|| {
            let settings = Settings::read(|key| {
                // A value that isn't text is invalid, not permission to connect directly.
                std::env::var_os(key).map(|s| s.into_string().unwrap_or_else(|_| "?".into()))
            });
            #[cfg(windows)]
            let settings = settings.with_system(windows::read);
            settings
        })
        .route(host, port, plain_http)
}

/// A DNS name or a numeric address. Keep everything else out of the CONNECT line.
fn valid_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= 253
        && name.split('.').all(|label| !label.is_empty() && label.len() <= 63 && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Split a host with an optional port. IPv6 with a port must be bracketed.
fn endpoint(text: &str) -> Option<(&str, Option<u16>)> {
    let (host, tail) = if let Some(v6) = text.strip_prefix('[') {
        let (host, tail) = v6.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        (host, tail)
    } else if let Some(colon) = text.find(':') {
        text.split_at_checked(colon)?
    } else {
        (text, "")
    };
    let port = if tail.is_empty() {
        None
    } else {
        let digits = tail.strip_prefix(':')?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(digits.parse::<u16>().ok().filter(|p| *p != 0)?)
    };
    Some((host, port))
}

/// Match the original host, never resolve it to decide whether to bypass the proxy.
fn excludes(rule: &str, host: &str, port: u16) -> bool {
    if rule == "*" {
        return true;
    }
    if rule.is_empty() {
        return false;
    }
    let host = host.trim_end_matches('.');
    if let Some((network, bits)) = rule.split_once('/') {
        let Ok(bits) = bits.parse::<u32>() else { return false };
        return match (host.parse::<IpAddr>(), network.parse::<IpAddr>()) {
            (Ok(IpAddr::V4(ip)), Ok(IpAddr::V4(net))) => (ip.to_bits() ^ net.to_bits()).leading_zeros() >= bits,
            (Ok(IpAddr::V6(ip)), Ok(IpAddr::V6(net))) => (ip.to_bits() ^ net.to_bits()).leading_zeros() >= bits,
            _ => false,
        };
    }
    if let Ok(ip) = rule.parse::<IpAddr>() {
        return host.parse() == Ok(ip);
    }
    let Some((name, only)) = endpoint(rule) else { return false };
    if only.is_some_and(|p| p != port) {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return name.parse() == Ok(ip);
    }
    let name = name.strip_prefix("*.").or_else(|| name.strip_prefix('.')).unwrap_or(name).trim_end_matches('.');
    if !valid_name(name) || name.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.eq_ignore_ascii_case(name)
        || host.get(host.len().saturating_sub(name.len() + 1)..).and_then(|s| s.strip_prefix('.')).is_some_and(|s| s.eq_ignore_ascii_case(name))
}

pub(crate) fn failed(host: &str) -> NetError {
    NetError::Connect { host: host.to_owned(), reason: said!("the HTTP proxy couldn't open a connection to the server") }
}

impl Proxy {
    /// Both requests must actually use the same numeric loopback proxy. A bypass
    /// for either host must never turn a DNS query into a direct connection.
    #[cfg(feature = "experimental-fake-ip")]
    pub(crate) fn same_local_endpoint(&self, other: &Self) -> bool {
        self.port == other.port && self.host == other.host && self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }

    fn parse(text: &str) -> Result<Self, ()> {
        let authority = match text.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
            Some(_) => return Err(()),
            None => text,
        };
        let (host, port) = endpoint(authority.strip_suffix('/').unwrap_or(authority)).ok_or(())?;
        if !valid_name(host) && host.parse::<IpAddr>().is_err() {
            return Err(());
        }
        Ok(Self { host: host.to_owned(), port: port.unwrap_or(80) })
    }

    pub(crate) fn named(&self, host: &str, port: u16, patience: Duration) -> io::Result<TcpStream> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.checked(SocketAddr::new(ip, port), patience);
        }
        if !valid_name(host) {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.tunnel(&format!("{host}:{port}"), patience)
    }

    pub(crate) fn checked(&self, address: SocketAddr, patience: Duration) -> io::Result<TcpStream> {
        self.tunnel(&address.to_string(), patience)
    }

    fn tunnel(&self, authority: &str, patience: Duration) -> io::Result<TcpStream> {
        let deadline = Instant::now() + patience;
        let addresses: Vec<_> = (self.host.as_str(), self.port).to_socket_addrs()?.take(transport::MAX_ADDRESSES).collect();
        let mut tcp = transport::connect_first(&addresses, left(deadline)?).map_err(|_| ErrorKind::NotConnected)?;
        let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        tcp.set_write_timeout(Some(left(deadline)?))?;
        tcp.write_all(request.as_bytes())?;
        accept(&mut tcp, deadline)?;
        Ok(tcp)
    }
}

fn left(deadline: Instant) -> io::Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    if time.is_zero() { Err(ErrorKind::TimedOut.into()) } else { Ok(time) }
}

/// No buffering past the end of the header: the next byte can already be the
/// greeting of an IMAP or SMTP server. Never echo a proxy's reply to the owner.
fn accept(tcp: &mut TcpStream, deadline: Instant) -> io::Result<()> {
    let mut header = Vec::new();
    let mut byte = [0];
    for _ in 0..16 * 1024 {
        tcp.set_read_timeout(Some(left(deadline)?))?;
        tcp.read_exact(&mut byte)?;
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            let line = header.split(|b| *b == b'\r').next().unwrap_or_default();
            let status = line.strip_prefix(b"HTTP/1.1 ").or_else(|| line.strip_prefix(b"HTTP/1.0 "));
            if let Some([b'2', b'0'..=b'9', b'0'..=b'9', rest @ ..]) = status
                && (rest.is_empty() || rest.starts_with(b" "))
                && header.split(|b| *b == b'\n').all(|line| line.is_empty() || line.strip_suffix(b"\r").is_some_and(|s| !s.contains(&b'\r')))
            {
                return Ok(());
            }
            return Err(ErrorKind::ConnectionRefused.into());
        }
    }
    Err(ErrorKind::InvalidData.into())
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
pub(crate) mod tests;
