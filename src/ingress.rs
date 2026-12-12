//! One Pingora worker pool, with independent host tables and TLS settings per listener.
use crate::{
    auth, device,
    model::{Listener, Scope, Text},
    plain, proxy, quic, routes,
    routing::ListenerHosts,
    site::SITE,
    tls,
};
use anyhow::Result;
use async_trait::async_trait;
use pingora::{
    apps::HttpServerOptions,
    connectors::ConnectorOptions,
    listeners::{tls::TlsSettings, TcpSocketOptions},
    proxy::{HttpProxy, ProxyServiceBuilder},
    server::{configuration::ServerConf, ListenFds, ShutdownWatch},
    services::{listening, Service},
};
use std::{sync::Arc, time::Duration};
use tokio::task::JoinSet;

type Proxy = listening::Service<HttpProxy<proxy::Gateway>>;

// Recreate only the transport when a device changes. The site's compiled
// tables, authentication store, certificate cache and rules stay shared.
#[derive(Clone)]
pub(crate) struct Plan {
    pub listener: &'static Listener,
    pub hosts: Arc<ListenerHosts>,
    pub cache: Arc<tls::Certificates>,
    pub http3: Option<Arc<HttpProxy<proxy::Gateway>>>,
    conf: Arc<ServerConf>,
    idle_slots: usize,
    auth: Option<Arc<auth::Auth>>,
    rules: Arc<routes::Rules>,
}

impl Plan {
    fn gateway(&self) -> proxy::Gateway {
        proxy::Gateway::new(
            self.listener,
            self.hosts.clone(),
            self.auth.clone(),
            self.rules.clone(),
        )
    }

    pub fn tcp(&self) -> Result<Proxy> {
        let mut options = ConnectorOptions::from_server_conf(&self.conf);
        options.keepalive_pool_size = self.idle_slots;
        let mut server = HttpServerOptions::default();
        server.h2_idle_timeout = Some(Duration::from_secs(self.listener.http2_idle_seconds));
        let mut service = ProxyServiceBuilder::new(&self.conf, self.gateway())
            .client_options(options)
            .name(self.listener.name)
            .server_options(server)
            .build();
        if self.listener.redirect_plain {
            service
                .endpoints()
                .set_pre_tls_callback(Arc::new(plain::Redirect(self.hosts.clone())));
        }
        for address in self.listener.binds {
            let addr: std::net::SocketAddr = address.parse()?;
            let mut opt = TcpSocketOptions::default();
            if addr.is_ipv6() {
                opt.ipv6_only = Some(true);
            }
            if self.listener.https {
                let mut settings =
                    TlsSettings::with_callbacks(Box::new(tls::Handshake(self.hosts.clone())))?;
                settings.set_cert_resolver(Arc::new(tls::Resolver(
                    self.cache.clone(),
                    self.hosts.clone(),
                )));
                settings.enable_h2();
                service.add_tls_with_settings(address, Some(opt), settings);
            } else {
                service.add_tcp_with_settings(address, opt);
            }
        }
        Ok(service)
    }
}

pub struct Ingress {
    services: Vec<(Proxy, Plan)>,
    devices: Vec<(Plan, Text)>,
}

impl Ingress {
    pub fn new(conf: &Arc<ServerConf>) -> Result<Self> {
        let cache = Arc::new(tls::Certificates::default());
        if let Err(e) = cache.refresh() {
            log::warn!("{e}")
        }
        cache.control()?;
        let auth = auth::Auth::open()?;
        let rules = routes::Rules::load()?;
        let mut services = Vec::new();
        let mut devices = Vec::new();
        // Each device-bound TCP service and each logical HTTP/3 listener owns a connector.
        // Budget idle sockets across them independently of the worker count.
        let connectors: usize = SITE
            .listeners
            .iter()
            .map(|l| {
                let tcp = match l.scope {
                    Scope::Devices { names, .. } => names.len(),
                    Scope::Any => 1,
                };
                tcp + usize::from(l.http3)
            })
            .sum();
        use rustix::process::{getrlimit, Resource};
        let fd_limit = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
        let budget = (fd_limit / 4).min(256) as usize;
        // Keep at least one reusable connection per connector on very large sites.
        let idle_slots = (budget / connectors.max(1)).max(1);
        for l in SITE.listeners {
            let mut plan = Plan {
                http3: None,
                listener: l,
                hosts: Arc::new(ListenerHosts::new(l, SITE.hosts)?),
                cache: cache.clone(),
                conf: conf.clone(),
                idle_slots,
                auth: auth.clone(),
                rules: rules.clone(),
            };
            if l.http3 {
                // http_proxy sizes its connector as threads * per-worker slots.
                // It runs on our existing ingress pool and creates no worker threads.
                let options = ServerConf {
                    threads: 1,
                    upstream_keepalive_pool_size: idle_slots,
                    max_retries: conf.max_retries,
                    ..Default::default()
                };
                plan.http3 = Some(Arc::new(pingora::proxy::http_proxy(
                    &Arc::new(options),
                    plan.gateway(),
                )));
            }
            match l.scope {
                Scope::Any => services.push((plan.tcp()?, plan)),
                Scope::Devices { names, .. } => {
                    for &name in names {
                        devices.push((plan.clone(), name));
                    }
                }
            }
        }
        Ok(Self { services, devices })
    }
}

#[async_trait]
impl Service for Ingress {
    fn name(&self) -> &str {
        "Gate ingress"
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        // Only ordinary sockets participate in Pingora's process-wide fd table.
        let mut addresses = Vec::new();
        for (service, _) in &self.services {
            addresses.extend(service.listen_addresses()?);
        }
        Some(addresses)
    }

    async fn start_service(
        &mut self,
        fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        let mut tasks = JoinSet::new();
        for (mut service, plan) in self.services.drain(..) {
            // Bind UDP before starting the corresponding TCP listener. An
            // observable unscoped TCP socket therefore implies QUIC is bound.
            if plan.http3.is_some() {
                let endpoints = quic::bind(&plan, None).unwrap_or_else(|err| {
                    log::error!("binding HTTP/3 listener {}: {err:#}", plan.listener.name);
                    std::process::exit(1)
                });
                let mut stop = shutdown.clone();
                tasks.spawn(async move {
                    tokio::select! {
                        _ = endpoints.accept(&plan, stop.clone()) => (),
                        _ = stop.wait_for(|v| *v) => (),
                    }
                    format!("{} HTTP/3", plan.listener.name)
                });
            }
            let fds = fds.clone();
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                service.start_service(fds, shutdown, listeners_per_fd).await;
                service.name().to_owned()
            });
        }
        for (plan, name) in self.devices.drain(..) {
            let shutdown = shutdown.clone();
            tasks.spawn(async move {
                device::supervise(&plan, name, shutdown, listeners_per_fd).await;
                format!("{} on {name}", plan.listener.name)
            });
        }

        // A failed bind panics inside Pingora's listening service. Propagate
        // failure to systemd even if the other listeners are still accepting.
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(_) if *shutdown.borrow() => continue,
                Ok(name) => log::error!("listener {name} stopped before shutdown"),
                Err(err) => log::error!("listener task failed: {err}"),
            }
            std::process::exit(1);
        }
    }
}
