// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use super::*;
use crate::fake::{FakeHttp, json_answer};
use crate::pictures::{Dial, Limits, PictureError, Reach, fetch_with, unreachable_host};
use crate::tls_test_support::{Authority, trusting};

const PICTURE: &str = "http://pictures.example:8088/logo.png?private";
const PUBLIC: &str = "93.184.216.34";
const FAKE: &str = "198.18.0.4";

fn answer(kind: u16, ip: &str) -> Vec<u8> {
    json_answer("200 OK", &format!(r#"{{"Status":0,"TC":false,"Answer":[{{"type":{kind},"data":"{ip}"}}]}}"#))
}

fn empty() -> Vec<u8> {
    json_answer("200 OK", r#"{"Status":0,"TC":false}"#)
}

/// The system's answer is fixed. Even a public connection goes only to the test server.
fn download(url: &str, system: &[&str], local: Option<u16>, dial: Option<Dial>) -> Result<Vec<u8>, PictureError> {
    let lookup = |host: &str, port, patience, cancel: &Cancel| {
        let found = system.iter().map(|ip| SocketAddr::new(ip.parse().unwrap(), port)).collect();
        resolve(host, port, found, local.and_then(NonZeroU16::new), Instant::now() + patience, cancel)
    };
    let dial = dial.unwrap_or_else(|| Arc::new(|_, _| Err(std::io::ErrorKind::ConnectionRefused.into())));
    fetch_with(url, &Reach { lookup: &lookup, stand_ins: &[], dial: Some(dial) }, &Limits::default())
}

fn to_picture(port: u16) -> Dial {
    Arc::new(move |address, timeout| {
        assert_eq!(address, format!("{PUBLIC}:8088").parse().unwrap());
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout)
    })
}

#[test]
fn only_an_opted_in_wholly_synthetic_answer_is_replaced() {
    let proxy = FakeHttp::start(|n, _| if n == 0 { answer(1, PUBLIC) } else { empty() });
    let page = FakeHttp::answering(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x89PNG".to_vec());
    let local = Some(proxy.port);
    assert_eq!(download(PICTURE, &[FAKE], None, None), Err(PictureError::NotPublic));
    for system in [&[FAKE, PUBLIC][..], &[FAKE, "10.0.0.1"], &["127.0.0.1"], &["192.168.1.1"], &[FAKE; MAX_LOOKED_UP]] {
        assert_eq!(download(PICTURE, system, local, None), Err(PictureError::NotPublic));
    }
    for host in ["localhost", "mail.localhost", FAKE, "198.19.255.255", "198.18.0.4.", "[::1]", "127.0.0.1", "10.0.0.1"] {
        assert_eq!(download(&format!("http://{host}/"), &[FAKE], local, None), Err(PictureError::NotPublic));
    }
    assert_eq!(download(PICTURE, &[PUBLIC], local, Some(to_picture(page.port))).unwrap(), b"\x89PNG");
    assert_eq!(proxy.asked(), 0);
    assert_eq!(download(PICTURE, &[FAKE, "198.19.0.5"], local, Some(to_picture(page.port))).unwrap(), b"\x89PNG");
    assert_eq!(proxy.asked(), 2);
    for (n, kind) in ["A", "AAAA"].iter().enumerate() {
        let request = proxy.request(n);
        assert!(request.starts_with(&format!("GET /dns/query?name=pictures.example&type={kind} HTTP/1.1\r\n")));
        assert!(!request.contains("private") && !request.contains("logo.png"));
    }
    assert!(page.request(1).starts_with("GET /logo.png?private HTTP/1.1\r\nHost: pictures.example:8088\r\n"));
}

#[test]
fn https_still_uses_the_picture_hosts_name() {
    let proxy = FakeHttp::start(|n, _| if n == 0 { answer(1, PUBLIC) } else { empty() });
    let authority = Authority::new("MailCraft Test Authority");
    let config = authority.server(&["pictures.example"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dial = to_picture(listener.local_addr().unwrap().port());
    let page = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), stream);
        let request: Vec<_> = BufReader::new(&mut tls).lines().map(Result::unwrap).take_while(|s| !s.is_empty()).collect();
        assert_eq!(tls.conn.server_name(), Some("pictures.example"));
        assert!(request.iter().any(|s| s == "Host: pictures.example:8088"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x89PNG").unwrap();
        tls.flush().unwrap();
    });
    trusting(vec![authority.root()], || {
        let url = "https://pictures.example:8088/logo.png";
        assert_eq!(download(url, &[FAKE], Some(proxy.port), Some(dial)).unwrap(), b"\x89PNG");
    });
    page.join().unwrap();
}

#[test]
fn the_whole_local_answer_must_be_public_even_across_families() {
    for ip in ["127.0.0.1", "10.0.0.1", "169.254.169.254", FAKE, "::1", "fc00::1", "::ffff:192.168.1.1", "64:ff9b::a00:1"] {
        let proxy = FakeHttp::start(move |n, _| match (n, ip.contains(':')) {
            (0, false) => answer(1, ip),
            (0, true) => answer(1, PUBLIC),
            (_, true) => answer(28, ip),
            _ => empty(),
        });
        assert_eq!(download(PICTURE, &[FAKE], Some(proxy.port), None), Err(PictureError::NotPublic), "{ip}");
    }
}

#[test]
fn a_redirect_checks_the_name_again_and_never_dials_a_rebound_address() {
    let proxy = FakeHttp::start(|n, _| match n {
        0 => answer(1, PUBLIC),
        2 => answer(1, "192.168.0.1"),
        _ => empty(),
    });
    let page = FakeHttp::answering(b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".to_vec());
    assert_eq!(download(PICTURE, &[FAKE], Some(proxy.port), Some(to_picture(page.port))), Err(PictureError::NotPublic));
    assert_eq!(proxy.asked(), 4);
    assert_eq!(page.asked(), 1);
}

#[test]
fn a_failed_or_incomplete_lookup_never_uses_a_partial_answer() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let failed = |port| {
        assert_eq!(download(PICTURE, &[FAKE], Some(port), None), Err(unreachable_host("pictures.example", "the name couldn't be looked up")));
    };
    failed(closed);
    for bad in [
        json_answer("401 Unauthorized", ""),
        b"HTTP/1.1 302 Found\r\nLocation: /another\r\nContent-Length: 0\r\n\r\n".to_vec(),
        json_answer("200 OK", "broken"),
        json_answer("200 OK", r#"{"Status":2,"TC":false}"#),
        json_answer("200 OK", r#"{"Status":0,"TC":true}"#),
        answer(28, "bad"),
        answer(28, PUBLIC),
    ] {
        let proxy = FakeHttp::start(move |n, _| if n == 0 { answer(1, PUBLIC) } else { bad.clone() });
        failed(proxy.port);
        assert_eq!(proxy.asked(), 2);
    }
}
