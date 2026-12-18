// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real picture, DNS, TLS and proxy paths, with no outside connections.
use super::super::{Limits, PictureError, Reach, fetch_with, unsubscribe_with};
use super::*;
use crate::proxy::tests::{fixture, head, tunnel};
use crate::tls_test_support::{Authority, trusting};
use serde_json::json;
use std::io::Write;
use std::net::TcpListener;
use std::time::Duration;

fn address(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), 443)
}

#[test]
fn only_an_entire_set_of_synthetic_answers_can_qualify() {
    let fake = address("198.18.0.4");
    assert!(synthetic(&[fake, address("198.19.255.254")]));
    assert!(!synthetic(&[]));
    assert!(!synthetic(&[fake; MAX_LOOKED_UP + 1]));
    for other in ["198.17.255.255", "198.20.0.1", "127.0.0.1", "10.0.0.1", "::1", "::ffff:198.18.1.2", "93.184.216.34"] {
        assert!(!synthetic(&[fake, address(other)]));
    }
    for host in ["localhost", "router.lan", "files.local.", "private.home.arpa", "printer", "127.1", "0x7f.0x1", "bad..example"] {
        assert!(domain(host).is_none(), "{host}");
    }
}

fn response(kind: u64, rows: Value) -> Value {
    json!({"Status":0,"TC":false,"Question":[{"name":"pictures.example.","type":kind}],"Answer":rows})
}

#[test]
fn accept_a_cdn_alias_and_nodata_but_no_truncation_or_unrelated_records() {
    let data = response(
        1,
        json!([
            {"name":"pictures.example.","type":5,"data":"edge.example."},
            {"name":"EDGE.example.","type":1,"data":"93.184.216.34"}
        ]),
    );
    let parse = |v: &Value| records(v.to_string().as_bytes(), "pictures.example", 1);
    assert_eq!(parse(&data).unwrap(), vec![address("93.184.216.34").ip()]);
    let mut empty = response(1, json!([]));
    empty.as_object_mut().unwrap().remove("Answer");
    assert_eq!(parse(&empty), Some(Vec::new()));
    for (field, value) in [("TC", json!(true)), ("Status", json!(2)), ("Question", json!([])), ("Answer", json!(null))] {
        let mut bad = data.clone();
        bad[field] = value;
        assert_eq!(parse(&bad), None);
    }
    for (field, value) in [("type", json!(28)), ("name", json!("other.example")), ("data", json!("::1"))] {
        let mut bad = data.clone();
        bad["Answer"][1][field] = value;
        assert_eq!(parse(&bad), None);
    }
}

fn nothing_waiting(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

fn fake(_: &str, port: u16, _: Duration, _: &Cancel) -> Vec<SocketAddr> {
    vec![SocketAddr::from(([198, 18, 0, 4], port))]
}

#[test]
fn no_lookup_for_literals_mixed_answers_unsubscribe_clipboard_or_direct_routes() {
    let reach = Reach { lookup: &fake, stand_ins: &[], dial: None };
    let at = "https://pictures.example/logo.png";
    let limits = Limits { mail_picture: true, patience: Duration::from_secs(1), ..Limits::default() };
    assert_eq!(fetch_with(at, &reach, &limits), Err(PictureError::NotPublic));
    let listener = fixture();
    assert_eq!(fetch_with("https://198.18.0.4/logo.png", &reach, &limits), Err(PictureError::NotPublic));
    assert_eq!(fetch_with(at, &reach, &Limits { https_only: true, ..Limits::default() }), Err(PictureError::NotPublic));
    assert!(unsubscribe_with(at, &reach, &Limits::default()).is_err());
    let mixed = |_: &str, _: u16, _: Duration, _: &Cancel| vec![address("198.18.0.4"), address("10.1.2.3")];
    assert_eq!(fetch_with(at, &Reach { lookup: &mixed, ..reach }, &limits), Err(PictureError::NotPublic));
    nothing_waiting(&listener);
}

fn picture(v6: Value, redirect: bool) -> Result<Vec<u8>, PictureError> {
    let authority = Authority::new("Test resolver and picture");
    let listener = fixture();
    let resolver = Url::parse(dns::RESOLVERS.first().unwrap()).unwrap();
    let config = authority.server(&[&resolver.host, "pictures.example"]);
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let serve = |dest: &str, host: &str, path: &str, status: &str, bytes: &[u8]| {
                let mut tcp = tunnel(&listener, dest);
                tcp.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config.clone()).unwrap(), tcp);
                let request = head(&mut tls);
                assert_eq!(tls.conn.server_name(), Some(host));
                assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
                let name = if host == "pictures.example" { "pictures.example:8443" } else { host };
                assert!(request.contains(&format!("\r\nHost: {name}\r\n")));
                write!(tls, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
                tls.write_all(bytes).unwrap();
                tls.flush().unwrap();
            };
            let dns_reply = |kind: &str, body: &Value| {
                serve(
                    &format!("{}:443", resolver.host),
                    &resolver.host,
                    &format!("{}?name=pictures.example&type={kind}", resolver.path),
                    "200 OK",
                    body.to_string().as_bytes(),
                );
            };
            let a = |ip: &str| response(1, json!([{"name":"pictures.example.","type":1,"data":ip}]));
            dns_reply("A", &a("93.184.216.34"));
            dns_reply("AAAA", &v6);
            if v6 == response(28, json!([])) {
                let status = if redirect { "302 Found\r\nLocation: /again" } else { "200 OK" };
                serve("93.184.216.34:8443", "pictures.example", "/logo.png?only-for-origin", status, b"\x89PNG");
                if redirect {
                    dns_reply("A", &a("127.0.0.1"));
                    dns_reply("AAAA", &v6);
                }
            }
        });
        let reach = Reach { lookup: &fake, stand_ins: &[], dial: None };
        let limits = Limits { mail_picture: true, patience: Duration::from_secs(6), ..Limits::default() };
        let result = trusting(vec![authority.root()], || fetch_with("https://pictures.example:8443/logo.png?only-for-origin", &reach, &limits));
        server.join().unwrap();
        nothing_waiting(&listener);
        result
    })
}

#[test]
fn the_tunnel_pins_a_public_ip_but_tls_and_host_keep_the_picture_name() {
    assert_eq!(picture(response(28, json!([])), false).unwrap(), b"\x89PNG");
}

#[test]
fn a_rebound_redirect_cannot_open_another_picture_tunnel() {
    assert_eq!(picture(response(28, json!([])), true), Err(PictureError::NotPublic));
}

#[test]
fn an_incomplete_or_nonpublic_aaaa_answer_also_refuses_the_good_a_record() {
    for v6 in [json!({"Status":2}), response(28, json!([{"name":"pictures.example","type":28,"data":"fd00::1"}]))] {
        assert_eq!(picture(v6, false), Err(PictureError::NotPublic));
    }
}
