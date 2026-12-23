//! axioma-seal · private æ🔐 control room prototype (TEST credentials, harmless TEST checkpoints only).
//!   axioma-seal <state-dir> [port]     listens on 127.0.0.1 only
//! It approves exact zero-fuel TEST checkpoints; it has no execution endpoints.
use axioma_host::seal::{serve, SealStore};
use std::sync::{Arc, Mutex};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = a.get(1).cloned().unwrap_or_else(|| { eprintln!("usage: axioma-seal <state-dir> [port]"); std::process::exit(2) });
    let port = a.get(2).cloned().unwrap_or("8787".into());
    let store = SealStore::open(std::path::Path::new(&dir)).unwrap_or_else(|e| { eprintln!("open state: {e:?}"); std::process::exit(1) });
    let l = std::net::TcpListener::bind(format!("127.0.0.1:{port}")).expect("bind loopback");
    eprintln!("æ🔐 control room (PRIVATE, TEST) on http://127.0.0.1:{port} · state {dir}");
    serve(l, Arc::new(Mutex::new(store)));
}
