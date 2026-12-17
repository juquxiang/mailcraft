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
