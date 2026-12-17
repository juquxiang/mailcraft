// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::*;
use std::cell::RefCell;
use std::net::TcpListener;
use std::thread;

use crate::transport::{Patience, Reach, Service};
use mailcraft_model::{Security, Server};

// Never send a fixture to a developer's real proxy or change the process environment.
thread_local! {
    static LOCAL: RefCell<Settings> = RefCell::new(Settings::read(|_| None));
}

pub(crate) fn route(host: &str, port: u16, plain: bool) -> Result<Option<Proxy>, NetError> {
    LOCAL.with_borrow(|settings| settings.route(host, port, plain))
}

pub(crate) fn fixture() -> TcpListener {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    LOCAL.set(Settings::read(|key| (key == "ALL_PROXY").then(|| format!("http://{addr}"))));
    listener
}

pub(crate) fn head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() < 4096);
    }
    String::from_utf8(head).unwrap()
}

pub(crate) fn tunnel(listener: &TcpListener, to: &str) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock && start.elapsed() < Duration::from_secs(5) => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("missing CONNECT: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert_eq!(head(&mut stream), format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n"));
    stream
}

#[test]
fn lower_case_wins_then_the_scheme_then_all() {
    let settings = Settings::read(|key| {
        Some(
            match key {
                "HTTPS_PROXY" => "other.example",
                "https_proxy" => "http://[::1]:8080/",
                "ALL_PROXY" => "proxy.example:8000",
                "no_proxy" => " .LOCAL.example, one.example:8443, 10.0.0.0/8, [::1]:443",
                _ => return None,
            }
            .into(),
        )
    });
    let destination = |host, port, plain| settings.route(host, port, plain).unwrap().map(|p| (p.host, p.port));
    for name in ["localhost.", "127.0.0.2", "::1", "local.example", "x.local.example.", "10.3.2.1"] {
        assert_eq!(destination(name, 443, false), None);
    }
    assert_eq!(destination("one.example", 8443, false), None);
    assert_eq!(destination("one.example", 443, false), Some(("::1".into(), 8080)));
    assert_eq!(destination("notlocal.example", 80, true), Some(("proxy.example".into(), 8000)));
    assert!(excludes("*", "any.example", 443));
    assert!(excludes("2001:db8::/32", "2001:db8::4", 443));
    assert!(!excludes("2001:db8::/129", "2001:db8::4", 443));
    assert!(excludes("[2001:db8::1]:443", "2001:db8::1", 443));
    assert!(!excludes("*.example", "example.org", 443));
    assert!(Settings::read(|_| None).route("mail.example", 993, false).unwrap().is_none());
}

#[test]
fn an_unsupported_proxy_fails_closed_without_showing_its_value() {
    for value in [
        "http://user:secret@proxy.example",
        "https://proxy.example",
        "socks5://proxy.example",
        "host:0",
        "host:65536",
        "host:123/path",
        "host\r\nx",
        "http://",
        "host?query",
    ] {
        let settings = Settings::read(|key| (key == "HTTPS_PROXY").then(|| value.into()));
        let Err(NetError::Config(reason)) = settings.route("mail.example", 993, false) else { panic!("accepted invalid setting") };
        assert!(!reason.to_string().contains(value));
    }
    for host in ["name\r\nNew", "name/path", "name@host", "name:42", "name\0"] {
        assert!(!valid_name(host));
    }
}

#[test]
fn starttls_keeps_the_first_greeting_even_when_it_arrives_with_the_proxy_reply() {
    let listener = fixture();
    let mail = Server { host: "mail.example".into(), port: 0, security: Security::StartTls };
    for (service, port, greeting) in [(Service::Imap, 143, "* OK hello\r\n"), (Service::Smtp, 587, "220 ready\r\n")] {
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut peer = tunnel(&listener, &format!("mail.example:{port}"));
                peer.write_all(format!("HTTP/1.1 200 OK\r\nVia: test\r\n\r\n{greeting}").as_bytes()).unwrap();
            });
            let (mut stream, name) = transport::open(&mail, service, &Patience::default()).unwrap();
            assert_eq!(name, mail.host);
            let mut data = vec![0; greeting.len()];
            stream.read_exact(&mut data).unwrap();
            assert_eq!(data, greeting.as_bytes());
        });
    }
}

#[test]
fn a_provider_lookup_uses_a_name_for_doh_but_only_checked_addresses_for_autoconfig() {
    let listener = fixture();
    let open = |host: &str, reach| {
        let server = Server { host: host.into(), port: 443, security: Security::Tls };
        transport::open_reaching(&server, Service::Http, &Patience::default(), None, reach)
    };
    for host in ["198.18.1.1", "10.1.2.3", "127.0.0.1"] {
        assert!(open(host, Reach::Public).is_err());
    }
    for (host, reach) in [("resolver.example", Reach::Any), ("93.184.216.34", Reach::Public)] {
        thread::scope(|scope| {
            scope.spawn(|| {
                tunnel(&listener, &format!("{host}:443")).write_all(b"HTTP/1.1 407 secret\r\n\r\n").unwrap();
            });
            let Err(NetError::Connect { reason, .. }) = open(host, reach) else { panic!("expected proxy refusal") };
            assert!(!reason.to_string().contains("secret"));
        });
    }
}

#[test]
fn truncated_oversized_or_unsuccessful_replies_cannot_start_a_tunnel() {
    let listener = fixture();
    let proxy = route("mail.example", 993, false).unwrap().unwrap();
    for response in [
        "HTTP/1.1 200 OK\r\n",
        "HTTP/1.1 2000 OK\r\n\r\n",
        "HTTP/1.1 302 Moved\r\n\r\n",
        "garbage 200 OK\r\n\r\n",
        &format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(16384)),
    ] {
        thread::scope(|scope| {
            scope.spawn(|| {
                let mut peer = tunnel(&listener, "[2001:db8::1]:993");
                let _ = peer.write_all(response.as_bytes());
            });
            assert!(proxy.named("2001:db8::1", 993, Duration::from_secs(3)).is_err());
        });
    }
    drop(listener);
    assert!(proxy.named("mail.example", 993, Duration::from_secs(2)).is_err());
}
