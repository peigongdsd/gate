mod auth;
mod device;
mod ingress;
mod model;
mod plain;
mod proxy;
mod quic;
mod ready;
mod routes;
mod routing;
mod site;
mod tls;
use anyhow::{ensure, Result};
use model::{Action, RouteMatch};
use pingora::server::{configuration::ServerConf, Server};
use site::SITE;

const MAX_HEADER_BYTES: usize = 32 * 1024;

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match std::env::args().nth(1).as_deref().unwrap_or("serve") {
        "describe" => {
            use sha2::{Digest, Sha256};
            println!(
                "site sha256 {:x}",
                Sha256::digest(include_bytes!("site.rs"))
            );
            for l in SITE.listeners {
                println!("listener {} {:?} {:?}", l.name, l.binds, l.scope);
            }
            for (i, h) in SITE.hosts.iter().enumerate() {
                println!("host {} {}", h.name, h.origin);
                println!("  routing {}", routing::backend(i));
                for r in h.routes {
                    let action = match &r.action {
                        Action::Proxy { pool, .. } => format!("proxy {}", SITE.pools[pool.0].name),
                        Action::Redirect {
                            status,
                            origin,
                            target,
                        } => {
                            format!("redirect {status} {origin}{target}")
                        }
                        Action::File(file) => format!("file {}", file.root),
                        Action::Return(status) => format!("return {status}"),
                    };
                    let matcher = match r.matcher {
                        RouteMatch::Regex => "regex",
                        RouteMatch::Exact => "exact",
                        RouteMatch::Prefix => "prefix",
                    };
                    let policy = r.policy.map_or("public", |id| SITE.policies[id.0].name);
                    println!("  {matcher} {} -> {action} [{policy}]", r.path);
                }
            }
            return Ok(());
        }
        "status" => return tls::command(b'S'),
        "reload-certificates" => return tls::command(b'R'),
        "serve" => (),
        _ => anyhow::bail!("expected serve, describe, status or reload-certificates"),
    }
    ensure!(
        !SITE.listeners.is_empty(),
        "build a configured Gate with the NixOS module"
    );
    // Install before Pingora or any outbound client initializes rustls.
    tls::install_provider()?;
    let conf = ServerConf {
        max_retries: 4, // total connection attempts across resolved addresses
        threads: std::thread::available_parallelism()?.get().min(16),
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(30),
        ..Default::default()
    };
    let mut srv = Server::new_with_opt_and_conf(None, conf);
    srv.bootstrap();
    srv.add_service(ingress::Ingress::new(&srv.configuration)?);
    ready::notify()?;
    srv.run_forever()
}
