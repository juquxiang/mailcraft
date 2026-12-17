// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A proxy on this machine stands in for the public internet. No real DNS or mail.
use super::*;
use crate::proxy::tests::{fixture, head, tunnel};
use crate::tls_test_support::{Authority, trusting};
use std::cell::Cell;

#[test]
fn connect_uses_only_the_checked_ip_but_tls_and_http_use_the_original_host() {
    let listener = fixture();
    let authority = Authority::new("MailCraft Test Authority");
    let server = authority.server(&["pictures.example"]);
    let peer = std::thread::spawn(move || {
        let mut tcp = tunnel(&listener, "93.184.216.34:443");
        tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let mut line = rustls::StreamOwned::new(rustls::ServerConnection::new(server).unwrap(), tcp);
        let request = head(&mut line);
        assert_eq!(line.conn.server_name(), Some("pictures.example"));
        assert!(request.starts_with("GET /logo.png HTTP/1.1\r\nHost: pictures.example\r\n"));
        line.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x89PNG").unwrap();
        line.flush().unwrap();
    });
    let lookups = Cell::new(0);
    let names = |host: &str, _: u16, _: Duration, _: &Cancel| {
        assert_eq!(host, "pictures.example");
        let count = lookups.get();
        lookups.set(count + 1);
        vec![if count == 0 { "93.184.216.34:443" } else { "127.0.0.1:443" }.parse().unwrap()]
    };
    let reach = Reach { lookup: &names, stand_ins: &[], dial: None };
    let picture = trusting(vec![authority.root()], || fetch_with("https://pictures.example/logo.png", &reach, &Limits::default()));
    peer.join().unwrap();
    assert_eq!(picture.unwrap(), b"\x89PNG");
    assert_eq!(lookups.get(), 1);
}

#[test]
fn a_redirect_checks_the_new_answer_before_asking_for_another_tunnel() {
    let listener = fixture();
    let peer = std::thread::spawn(move || {
        let mut tcp = tunnel(&listener, "93.184.216.34:80");
        tcp.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
        assert!(head(&mut tcp).starts_with("GET /first HTTP/1.1\r\n"));
        tcp.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    let first = Cell::new(true);
    let names =
        |_: &str, _: u16, _: Duration, _: &Cancel| vec![if first.replace(false) { "93.184.216.34:80" } else { "10.0.0.1:80" }.parse().unwrap()];
    let reach = Reach { lookup: &names, stand_ins: &[], dial: None };
    assert!(matches!(fetch_with("http://pictures.example/first", &reach, &Limits::default()), Err(PictureError::NotPublic)));
    peer.join().unwrap();
}

#[test]
fn fake_private_and_mixed_answers_never_reach_the_proxy() {
    let listener = fixture();
    for private in ["198.18.0.5:80", "198.19.1.2:80", "127.0.0.1:80", "10.0.0.3:80", "[::1]:80"] {
        for mixed in [true, false] {
            let names = |_: &str, _: u16, _: Duration, _: &Cancel| {
                let mut addresses = vec![private.parse().unwrap()];
                if mixed {
                    addresses.push("93.184.216.34:80".parse().unwrap());
                }
                addresses
            };
            let reach = Reach { lookup: &names, stand_ins: &[], dial: None };
            assert!(matches!(fetch_with("http://pictures.example/logo.png", &reach, &Limits::default()), Err(PictureError::NotPublic)));
        }
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
fn a_refused_tunnel_is_never_retried_directly() {
    let direct = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = direct.local_addr().unwrap();
    let listener = fixture();
    let peer = std::thread::spawn(move || {
        let mut tcp = tunnel(&listener, &at.to_string());
        tcp.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").unwrap();
    });
    let names = |_: &str, _: u16, _: Duration, _: &Cancel| vec![at];
    let reach = Reach { lookup: &names, stand_ins: &[at], dial: None };
    let limits = Limits { patience: Duration::from_secs(3), ..Limits::default() };
    let result = fetch_with(&format!("http://pictures.example:{}/logo.png", at.port()), &reach, &limits);
    peer.join().unwrap();
    assert!(matches!(result, Err(PictureError::Net(NetError::Connect { .. }))));
    direct.set_nonblocking(true).unwrap();
    assert_eq!(direct.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

// Test-only experiment for #2846. A synthetic resolver stands in for a service
// the owner might choose. No application setting or public DNS service is used.
fn replacement(host: &str, port: u16, budget: Duration, cancel: &Cancel) -> Option<Vec<SocketAddr>> {
    use crate::{dns, http};
    let domain = dns::domain_name(host)?;
    let until = Instant::now() + budget.min(dns::LOOKUP_TIMEOUT);
    let mut addresses = Vec::new();
    for (kind, number) in [("A", 1), ("AAAA", 28)] {
        if cancel.is_cancelled() {
            return None;
        }
        let question = http::form(&[("name", &domain), ("type", kind)]);
        let at = http::Url::parse(&format!("https://resolver.example/dns-query?{question}")).ok()?;
        let answer = http::get(&at, &[("Accept", "application/dns-json")], until.checked_duration_since(Instant::now())?).ok()?;
        let json: serde_json::Value = serde_json::from_slice(&answer.body).ok()?;
        if answer.status != 200 || json.get("Status")?.as_u64()? != dns::NO_ERROR {
            return None;
        }
        let records = json.get("Answer")?.as_array()?;
        if records.len() > MAX_LOOKED_UP {
            return None;
        }
        for record in records {
            if record.get("type")?.as_u64()? != number || record.get("name")?.as_str()?.trim_end_matches('.') != domain {
                return None;
            }
            let ip: IpAddr = record.get("data")?.as_str()?.parse().ok()?;
            if ip.is_ipv4() != (number == 1) {
                return None;
            }
            addresses.push(SocketAddr::new(ip, port));
        }
    }
    // fetch_with still calls addresses() on the complete result, as for system DNS.
    Some(addresses)
}

fn all_fake(addresses: &[SocketAddr]) -> bool {
    !addresses.is_empty() && addresses.iter().all(|a| matches!(a.ip(), IpAddr::V4(ip) if matches!(ip.octets(), [198,18 | 19,_,_])))
}

#[test]
fn only_a_complete_set_of_fake_addresses_qualifies_for_the_experiment() {
    let fake = SocketAddr::from(([198, 18, 0, 4], 443));
    let other = SocketAddr::from(([198, 19, 0, 4], 443));
    assert!(all_fake(&[fake, other]));
    assert!(!all_fake(&[]));
    for address in ["127.0.0.1:443", "93.184.216.34:443", "10.0.0.4:443", "[::1]:443"] {
        let other = address.parse().unwrap();
        assert!(!all_fake(&[other]));
        assert!(!all_fake(&[fake, other]));
    }
}

fn after_fake_ip(aaaa: &str, expect_picture: bool) -> Result<Vec<u8>, PictureError> {
    let proxy = fixture();
    let authority = Authority::new("MailCraft Test Authority");
    let config = authority.server(&["resolver.example", "pictures.example"]);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let reply = |to: &str, name: &str, path: &str, body: &[u8]| {
                let mut tcp = tunnel(&proxy, to);
                tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config.clone()).unwrap(), tcp);
                let request = head(&mut tls);
                assert_eq!(tls.conn.server_name(), Some(name));
                assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")), "{request}");
                assert!(request.to_ascii_lowercase().contains(&format!("\r\nhost: {name}\r\n")));
                write!(tls, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                tls.write_all(body).unwrap();
                tls.flush().unwrap();
            };
            let v4 = br#"{"Status":0,"Answer":[{"name":"pictures.example.","type":1,"data":"93.184.216.34"}]}"#;
            for (kind, answer) in [("A", v4.as_slice()), ("AAAA", aaaa.as_bytes())] {
                reply("resolver.example:443", "resolver.example", &format!("/dns-query?name=pictures.example&type={kind}"), answer);
            }
            if expect_picture {
                reply("93.184.216.34:443", "pictures.example", "/logo.png?only-for-the-origin", b"\x89PNG");
            }
        });
        let lookup = |host: &str, port: u16, budget: Duration, cancel: &Cancel| {
            // Represent the all-Fake-IP reply observed from Mihomo. Ordinary and
            // mixed answers must never trigger the second lookup.
            let system = vec![SocketAddr::from(([198, 18, 0, 4], port))];
            if all_fake(&system) { replacement(host, port, budget, cancel).unwrap_or(system) } else { system }
        };
        let reach = Reach { lookup: &lookup, stand_ins: &[], dial: None };
        let limits = Limits { patience: Duration::from_secs(6), ..Limits::default() };
        let result = trusting(vec![authority.root()], || fetch_with("https://pictures.example/logo.png?only-for-the-origin", &reach, &limits));
        proxy.set_nonblocking(true).unwrap();
        assert_eq!(proxy.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        result
    })
}

#[test]
fn synthetic_doh_over_connect_returns_a_public_address_without_learning_the_picture_path() {
    let empty = r#"{"Status":0,"Answer":[]}"#;
    assert_eq!(after_fake_ip(empty, true).unwrap(), b"\x89PNG");
}

#[test]
fn private_or_incomplete_aaaa_refuses_the_public_a_record_too() {
    let private = r#"{"Status":0,"Answer":[{"name":"pictures.example.","type":28,"data":"fd00::1"}]}"#;
    for answer in [private, r#"{"Status":2}"#, "bad JSON"] {
        assert!(matches!(after_fake_ip(answer, false), Err(PictureError::NotPublic)));
    }
}
