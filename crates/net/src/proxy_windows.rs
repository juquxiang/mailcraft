// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Windows Internet Settings for the default connection (#1407). Read once,
//! without running a configuration script or trying to discover a proxy on the LAN.

use std::net::IpAddr;

use super::{Proxy, endpoint};

pub(super) struct Manual {
    http: Option<Proxy>,
    https: Option<Proxy>,
    bypass: String,
}

#[cfg(all(windows, not(test)))]
pub(super) fn read() -> Result<Option<Manual>, ()> {
    use std::io::{self, ErrorKind};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE};

    // A missing key or value is normal. Don't turn a permissions or data error
    // into permission to bypass a proxy.
    fn optional<T>(result: io::Result<T>) -> Result<Option<T>, ()> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }

    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let policy = optional(machine.open_subkey_with_flags(r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", KEY_QUERY_VALUE))?;
    let per_user = match policy {
        Some(key) => optional(key.get_value::<u32, _>("ProxySettingsPerUser"))?,
        None => None,
    };
    let root = match per_user {
        Some(0) => machine,
        Some(1) | None => RegKey::predef(HKEY_CURRENT_USER),
        _ => return Err(()),
    };
    let Some(key) = optional(root.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", KEY_QUERY_VALUE))? else {
        return Ok(None);
    };
    let text = |name: &str| optional(key.get_value::<String, _>(name)).map(Option::unwrap_or_default);
    if !text("AutoConfigURL")?.trim().is_empty() {
        // A script could select a different route for every destination.
        return Err(());
    }
    match optional(key.get_value::<u32, _>("ProxyEnable"))? {
        Some(0) | None => Ok(None),
        Some(1) => Manual::parse(&text("ProxyServer")?, text("ProxyOverride")?).map(Some),
        _ => Err(()),
    }
}

impl Manual {
    pub(super) fn parse(server: &str, bypass: String) -> Result<Self, ()> {
        let server = server.trim();
        if !server.contains('=') {
            let proxy = Proxy::parse(server)?;
            return Ok(Self { http: Some(proxy.clone()), https: Some(proxy), bypass });
        }
        let mut http = None;
        let mut https = None;
        let mut socks = false;
        for entry in server.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let (scheme, address) = entry.split_once('=').ok_or(())?;
            let slot = match scheme.trim().to_ascii_lowercase().as_str() {
                "http" => &mut http,
                "https" => &mut https,
                "ftp" => continue,
                "socks" => {
                    socks = true;
                    continue;
                }
                _ => return Err(()),
            };
            if slot.is_some() {
                return Err(());
            }
            *slot = Some(Proxy::parse(address.trim())?);
        }
        // Windows can fill an unassigned protocol with SOCKS. Never silently
        // use a direct connection where that would be the fallback.
        if (http.is_none() && https.is_none()) || (socks && (http.is_none() || https.is_none())) {
            return Err(());
        }
        Ok(Self { http, https, bypass })
    }

    pub(super) fn route(&self, host: &str, port: u16, plain_http: bool) -> Option<Proxy> {
        let proxy = if plain_http { &self.http } else { &self.https };
        let proxy = proxy.as_ref()?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.bypass.split(';').any(|entry| matches_host(entry.trim(), &host, port)) {
            return None;
        }
        Some(proxy.clone())
    }
}

// ProxyOverride uses exact names and '*' patterns. Treating these as NO_PROXY
// suffixes would let a subdomain bypass a proxy selected for it.
fn matches_host(entry: &str, host: &str, port: u16) -> bool {
    if entry.eq_ignore_ascii_case("<local>") {
        return !host.is_empty() && !host.contains(['.', ':']) && host.parse::<IpAddr>().is_err();
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return host.parse() == Ok(ip);
    }
    let Some((name, only)) = endpoint(entry) else { return false };
    if only.is_some_and(|p| p != port) {
        return false;
    }
    if let Ok(ip) = name.parse::<IpAddr>() {
        return host.parse() == Ok(ip);
    }
    let pattern = name.trim_end_matches('.').to_ascii_lowercase();
    let Some((prefix, rest)) = pattern.split_once('*') else { return !pattern.is_empty() && host == pattern };
    let Some(mut remaining) = host.strip_prefix(prefix) else { return false };
    let mut parts = rest.split('*');
    let Some(suffix) = parts.next_back() else { return false };
    for part in parts {
        let Some((_, tail)) = remaining.split_once(part) else { return false };
        remaining = tail;
    }
    remaining.ends_with(suffix)
}
