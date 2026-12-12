// Compiled by build.rs and the test harness only. Never part of a serving site.
use crate::model::*;

pub(crate) const fn route(path: Text, matcher: RouteMatch, action: Action) -> Route {
    Route {
        path,
        matcher,
        action,
        signed: None,
        nginx_key: false,
        pass_authorization: false,
        drop_headers: &[],
        origin_up: None,
        networks: &[],
        exclude: &[],
        req_headers: &[],
        res_headers: &[],
        cross: false,
        origin_policy: OriginPolicy::Default,
        max_body: 0,
        strict_cookies: false,
        websocket: false,
        policy: None,
        api: false,
    }
}

pub static SITE: Site = Site {
    access_log: true,
    listeners: &[Listener {
        scope: Scope::Any,
        name: "local",
        names: &[("fixture.test", HostId(0))],
        binds: &["127.0.0.1:8080"],
        https: false,
        http3: false,
        http2_idle_seconds: 60,
        redirect_plain: false,
        compression: 0,
    }],
    hosts: &[Host {
        name: "fixture.test",
        origin: "http://fixture.test:8080",
        aliases: &[],
        certificate: None,
        redirect_http: false,
        redirect_unsafe: false,
        redirect_status: 308,
        callbacks: &[],
        table_prefixes: &["/api"],
        routes: &[
            route("/", RouteMatch::Prefix, Action::Return(204)),
            Route {
                exclude: &["/api/raw"],
                ..route("/api", RouteMatch::Prefix, Action::Return(200))
            },
            route("/api/42", RouteMatch::Exact, Action::Return(201)),
            route(
                "^/api/([0-9]+)$",
                RouteMatch::Regex,
                Action::Redirect {
                    origin: "",
                    target: "/items/$1",
                    status: 302,
                },
            ),
            route("/café", RouteMatch::Prefix, Action::Return(202)),
        ],
    }],
    pools: &[],
    providers: &[],
    policies: &[],
    networks: &[],
};
