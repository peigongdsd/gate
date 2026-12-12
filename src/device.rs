//! Supervise each interface independently. Device names are static, but Linux
//! attaches sockets to an ifindex which can change when a tunnel restarts.
use crate::{
    ingress::Plan,
    model::{Scope, Text},
    quic,
};
use anyhow::{bail, ensure, Result};
use pingora::{
    server::{Fds, ShutdownWatch},
    services::Service,
};
use rustix::net::netdevice::name_to_index;
use socket2::{Domain, Socket, Type};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    os::{fd::IntoRawFd, unix::net::UnixDatagram},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, time::sleep};

const INTERVAL: Duration = Duration::from_secs(1);
type Key = (Text, Text);
#[derive(Debug, PartialEq)]
enum State {
    Waiting,
    Active(u32),
    Failed(String),
}

// Accessed only on state transitions, readiness and explicit status requests.
static STATES: Mutex<BTreeMap<Key, State>> = Mutex::new(BTreeMap::new());

pub fn ready(listener: Text, scope: &Scope) -> bool {
    let states = STATES.lock().unwrap();
    match scope {
        Scope::Any => true,
        Scope::Devices {
            names,
            required_for_readiness,
        } => names.iter().all(|name| {
            // Even optional bindings must have attempted startup once.
            states
                .get(&(listener, name))
                .is_some_and(|state| !required_for_readiness || matches!(state, State::Active(_)))
        }),
    }
}

pub fn status() -> String {
    let mut out = String::new();
    for ((listener, device), state) in STATES.lock().unwrap().iter() {
        let state = match state {
            State::Waiting => "waiting".into(),
            State::Active(i) => format!("active (ifindex {i})"),
            State::Failed(reason) => format!("retrying ({reason})"),
        };
        out.push_str(&format!("\nlistener {listener} on {device}: {state}"));
    }
    out
}

pub fn bind(address: &str, kind: Type, interface: Option<&str>) -> Result<Socket> {
    let addr: SocketAddr = address.parse()?;
    let sock = Socket::new(Domain::for_address(addr), kind, None)?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    if let Some(name) = interface {
        ensure!(!name.is_empty(), "empty device name");
        sock.bind_device(Some(name.as_bytes()))?;
    }
    if kind == Type::STREAM {
        sock.set_reuse_address(true)?;
    }
    sock.bind(&addr.into())?;
    Ok(sock)
}

pub async fn supervise(plan: &Plan, name: Text, mut shutdown: ShutdownWatch, workers: usize) {
    let key = (plan.listener.name, name);
    let control = UnixDatagram::unbound().expect("interface lookup socket");
    let mut waiting = false;
    while !*shutdown.borrow() {
        let result = match name_to_index(&control, name) {
            Ok(index) => {
                waiting = false;
                run(plan, name, &control, index, &mut shutdown, workers).await
            }
            Err(rustix::io::Errno::NODEV) => Ok(()),
            Err(e) => Err(e.into()),
        };
        if *shutdown.borrow() {
            break;
        }
        if !waiting || result.is_err() {
            let state = match result {
                Ok(()) => State::Waiting,
                Err(e) => State::Failed(format!("{e:#}")),
            };
            waiting = state == State::Waiting;
            let mut states = STATES.lock().unwrap();
            if states.get(&key) != Some(&state) {
                log::warn!("listener {} on {name}: {state:?}", key.0);
                states.insert(key, state);
            }
        }
        tokio::select! {
            _ = sleep(INTERVAL) => (),
            _ = shutdown.wait_for(|v| *v) => break,
        }
    }
}

async fn run(
    plan: &Plan,
    name: Text,
    control: &UnixDatagram,
    index: u32,
    shutdown: &mut ShutdownWatch,
    workers: usize,
) -> Result<()> {
    let l = plan.listener;
    let mut service = plan.tcp()?;
    let mut sockets = Vec::new();
    for address in l.binds {
        let socket = bind(address, Type::STREAM, Some(name))?;
        socket.listen(1024)?;
        sockets.push((address.to_string(), socket));
    }
    let ends = quic::bind(plan, Some(name))?;
    ensure!(
        name_to_index(control, name)? == index,
        "interface changed during bind"
    );

    // Pingora keys inherited sockets by address alone. Give each device a
    // private table, transferring ownership only after all binds succeeded.
    let mut fds = Fds::new();
    for (addr, socket) in sockets {
        fds.add(addr, socket.into_raw_fd());
    }
    let (stop, rx) = watch::channel(false);
    let tcp = service.start_service(Some(Arc::new(fds.into())), rx, workers);
    tokio::pin!(tcp);
    STATES
        .lock()
        .unwrap()
        .insert((l.name, name), State::Active(index));
    log::info!("listener {} active on {name} (ifindex {index})", l.name);
    let changed = async {
        loop {
            sleep(INTERVAL).await;
            if name_to_index(control, name) != Ok(index) {
                break;
            }
        }
    };
    let aborted = tokio::select! {
        // Poll adoption before processing shutdown, even if it is already pending.
        biased;
        _ = &mut tcp => bail!("TCP listener stopped"),
        _ = ends.accept(plan, shutdown.clone()), if l.http3 => true,
        _ = shutdown.wait_for(|v| *v) => false,
        _ = changed => false,
    };
    drop(ends);
    let _ = stop.send(true);
    tcp.await;
    ensure!(!aborted, "HTTP/3 listener stopped");
    Ok(())
}
