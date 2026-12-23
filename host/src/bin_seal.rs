//! axioma-seal · private æ🔐 control room prototype (TEST credentials only).
//!   axioma-seal <state-dir> [port]     listens on 127.0.0.1 only
//! It approves exact checkpoints; it has no execution endpoints.
use axioma_host::seal::{handle, SealStore};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = a.get(1).cloned().unwrap_or_else(|| { eprintln!("usage: axioma-seal <state-dir> [port]"); std::process::exit(2) });
    let port = a.get(2).cloned().unwrap_or("8787".into());
    let mut store = SealStore::open(std::path::Path::new(&dir)).expect("open state");
    let l = TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind loopback");
    eprintln!("æ🔐 control room (PRIVATE, TEST) on http://127.0.0.1:{port} · state {dir}");
    for s in l.incoming().flatten() {
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new(); if r.read_line(&mut line).is_err() { continue }
        let mut it = line.split_whitespace(); let (m, p) = (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string());
        let mut len = 0usize;
        loop { let mut h = String::new(); if r.read_line(&mut h).is_err() || h == "\r\n" || h.is_empty() { break }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") { len = v.trim().parse().unwrap_or(0).min(65_536) } }
        let mut body = vec![0u8; len]; let _ = r.read_exact(&mut body);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let (code, ct, out) = handle(&mut store, &m, &p, &String::from_utf8_lossy(&body), now);
        let mut s = s;
        let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Robots-Tag: noindex\r\nConnection: close\r\n\r\n{out}", out.len());
    }
}
