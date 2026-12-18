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

fn windows_settings(server: &str, bypass: &str) -> Settings {
    Settings::read(|_| None).with_system(|| windows::Manual::parse(server, bypass.into()).map(Some))
}

#[test]
fn the_windows_proxy_is_used_for_web_and_mail_without_environment_variables() {
    let settings = windows_settings(" 127.0.0.1:7890 ", "");
    for port in [80, 443, 993, 465, 587] {
        let proxy = settings.route("mail.example", port, port == 80).unwrap().unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("127.0.0.1", 7890));
    }
    let off = Settings::read(|_| None).with_system(|| Ok(None));
    assert!(off.route("mail.example", 443, false).unwrap().is_none());
}

#[test]
fn windows_protocol_entries_select_separate_proxies_and_mail_uses_https() {
    let settings = windows_settings("http=web.example:8080; HTTPS = [::1]:7890;ftp=other.example;socks=localhost:1080;", "");
    let proxy = settings.route("pictures.example", 80, true).unwrap().unwrap();
    assert_eq!((proxy.host.as_str(), proxy.port), ("web.example", 8080));
    for port in [443, 143, 587] {
        let proxy = settings.route("mail.example", port, false).unwrap().unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("::1", 7890));
    }
    let only_https = windows_settings("https=proxy.example:7890", "");
    assert!(only_https.route("pictures.example", 80, true).unwrap().is_none());
}

#[test]
fn windows_bypass_patterns_are_not_domain_suffixes_and_do_not_need_dns() {
    let settings = windows_settings("localhost:7890", " <local>;exact.example;*.Corp.example;10.*;mail*:993;[2001:db8::1]:443;api-*.dev.*.org;");
    let direct = |host, port| settings.route(host, port, false).unwrap().is_none();
    for host in ["localhost", "127.0.0.1", "::1", "intranet", "EXACT.example.", "sub.corp.example", "10.0.1.5", "2001:db8::1", "api-x.dev.a.org"] {
        assert!(direct(host, 443), "{host}");
    }
    for host in ["sub.exact.example", "corp.example", "notcorp.example", "api-x.dev.a.org.example", "192.168.1.1", "2001:db8::2"] {
        assert!(!direct(host, 443), "{host}");
    }
    assert!(direct("mail.example", 993));
    assert!(!direct("mail.example", 443));
    assert!(!direct("2001:db8::1", 993));
}

#[test]
fn an_explicit_route_has_priority_over_windows_and_its_exceptions() {
    let settings = Settings::read(|key| match key {
        "HTTPS_PROXY" => Some("env.example:8080".into()),
        "NO_PROXY" => Some("direct.example".into()),
        _ => None,
    })
    .with_system(|| windows::Manual::parse("system.example:8081", "mail.example".into()).map(Some));
    assert_eq!(settings.route("mail.example", 443, false).unwrap().unwrap().host, "env.example");
    assert!(settings.route("mail.example", 80, true).unwrap().is_none());
    assert_eq!(settings.route("pictures.example", 80, true).unwrap().unwrap().host, "system.example");
    assert!(settings.route("direct.example", 443, false).unwrap().is_none());
    assert!(settings.route("direct.example", 80, true).unwrap().is_none());
    let all = Settings::read(|key| (key == "ALL_PROXY").then(|| "env.example".into())).with_system(|| panic!("both routes already set"));
    assert_eq!(all.route("mail.example", 993, false).unwrap().unwrap().host, "env.example");
}

#[test]
fn unreadable_or_invalid_windows_settings_never_default_to_a_direct_connection() {
    for value in
        ["", "user:secret@localhost:7890", "http=proxy:0", "https=one;https=two", "socks=localhost:1080", "http=one;socks=two", "https=bad\r\nentry"]
    {
        let settings = windows_settings(value, "*");
        assert!(matches!(settings.route("mail.example", 993, false), Err(NetError::Config(_))));
    }
    let settings = Settings::read(|key| (key == "HTTP_PROXY").then(|| "env.example".into())).with_system(|| Err(()));
    assert!(settings.route("example.org", 443, false).is_err());
    assert_eq!(settings.route("example.org", 80, true).unwrap().unwrap().host, "env.example");
    assert!(settings.route("localhost", 443, false).unwrap().is_none());
    let bad_env = Settings::read(|key| (key == "HTTPS_PROXY").then(|| "socks5://proxy.example".into()))
        .with_system(|| windows::Manual::parse("localhost:7890", String::new()).map(Some));
    assert!(bad_env.route("mail.example", 993, false).is_err());
}

#[cfg(feature = "experimental-fake-ip")]
#[test]
fn both_fake_ip_routes_must_use_the_same_literal_loopback_endpoint() {
    let local = Proxy::parse("127.0.0.1:7890").unwrap();
    assert!(local.same_local_endpoint(&local));
    let v6 = Proxy::parse("[::1]:7890").unwrap();
    assert!(v6.same_local_endpoint(&v6));
    assert!(!local.same_local_endpoint(&v6));
    assert!(!local.same_local_endpoint(&Proxy::parse("127.0.0.1:7891").unwrap()));
    for name in ["localhost:7890", "10.0.0.1:7890", "proxy.example:7890"] {
        let other = Proxy::parse(name).unwrap();
        assert!(!other.same_local_endpoint(&other));
    }
}
