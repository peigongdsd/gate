// Pingora starts its listener tasks after run_forever. Only sockets owned by
// this PID count toward readiness, including during a failed port takeover.
use crate::site::SITE;
use anyhow::Result;
use std::{
    collections::HashSet,
    ffi::OsStr,
    fs,
    net::SocketAddr,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr as UnixAddr, UnixDatagram},
        },
    },
    time::{Duration, Instant},
};
fn key(a: SocketAddr) -> String {
    let addr = match a.ip() {
        std::net::IpAddr::V4(v) => format!("{:08X}", u32::from_ne_bytes(v.octets())),
        std::net::IpAddr::V6(v) => v
            .octets()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| format!("{:08X}", u32::from_ne_bytes(*w)))
            .collect(),
    };
    format!("{addr}:{:04X}", a.port())
}
fn listening() -> HashSet<String> {
    let mut owned = HashSet::new();
    if let Ok(fds) = fs::read_dir("/proc/self/fd") {
        for e in fds.flatten() {
            if let Ok(link) = fs::read_link(e.path()) {
                if let Some(i) = link
                    .to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']'))
                {
                    owned.insert(i.to_string());
                }
            }
        }
    }
    let mut found = HashSet::new();
    for f in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        if let Ok(table) = fs::read_to_string(f) {
            for row in table.lines().skip(1) {
                let cols: Vec<_> = row.split_whitespace().collect();
                if cols.len() > 9 && cols[3] == "0A" && owned.contains(cols[9]) {
                    found.insert(cols[1].to_string());
                }
            }
        }
    }
    found
}
pub fn notify() -> Result<()> {
    let Some(dest) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let addr = if let Some(bytes) = dest.as_bytes().strip_prefix(b"@") {
        UnixAddr::from_abstract_name(bytes)?
    } else {
        UnixAddr::from_pathname(OsStr::new(&dest))?
    };
    let expected = SITE
        .listeners
        .iter()
        .filter(|l| matches!(l.scope, crate::model::Scope::Any))
        .flat_map(|l| l.binds)
        .map(|s| s.parse().map(key))
        .collect::<std::result::Result<HashSet<_>, _>>()?;
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            if expected.is_subset(&listening())
                && SITE
                    .listeners
                    .iter()
                    .all(|l| crate::device::ready(l.name, &l.scope))
                && SITE
                    .listeners
                    .iter()
                    .filter(|l| l.http3)
                    .all(|l| crate::quic::socket(l).exists())
            {
                if let Ok(sock) = UnixDatagram::unbound() {
                    if sock.send_to_addr(b"READY=1", &addr).is_ok() {
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        log::error!("listener readiness timed out");
        std::process::exit(1)
    });
    Ok(())
}
