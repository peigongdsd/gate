//! Compile the exact site that the target binary will use. A build dependency
//! keeps the compiler on the build host even for cross-compilation.
#[path = "src/fixture.rs"]
mod fixture;
#[allow(dead_code)]
#[path = "src/model.rs"]
mod model;
#[path = "src/site.rs"]
mod site;

use gate_codegen::{Kind, Rule};
use model::RouteMatch;
use std::{env, fmt::Write, fs, path::PathBuf};

fn main() {
    for file in ["src/model.rs", "src/site.rs", "src/fixture.rs"] {
        println!("cargo:rerun-if-changed={file}");
    }
    generate(&site::SITE, "selectors.rs");
    generate(&fixture::SITE, "fixture_selectors.rs");
}

fn generate(site: &model::Site, filename: &str) {
    let mut source = String::new();
    let mut selectors = Vec::new();
    // Acyclic sites can specialize the dispatch loop to a single pass.
    // Keep the same end-of-input template for accepting and rejecting states.
    for (i, host) in site.hosts.iter().enumerate() {
        let rules: Vec<_> = host
            .routes
            .iter()
            .map(|r| Rule {
                kind: match r.matcher {
                    RouteMatch::Exact => Kind::Exact,
                    RouteMatch::Prefix => Kind::Prefix,
                    RouteMatch::Regex => Kind::Regex,
                },
                path: r.path,
                exclude: r.exclude,
            })
            .collect();
        let prefixes = host.table_prefixes;
        // Every host gets a compiled selector. There is no runtime fallback:
        // a host that can't compile fails the build with an explanation.
        match gate_codegen::compile(&rules, prefixes) {
            Ok(body) => {
                writeln!(
                    source,
                    "#[allow(unused_mut, clippy::never_loop, clippy::question_mark)]\nfn host_{i}(path: &[u8]) -> Option<RouteId> {{\n{body}}}"
                )
                .unwrap();
                selectors.push(format!("host_{i}"));
            }
            Err(e) => {
                eprintln!("{}", gate_codegen::explain(host.name, &rules, prefixes, &e));
                std::process::exit(1);
            }
        }
    }
    writeln!(
        source,
        "static SELECTORS: [Selector; SITE.hosts.len()] = [{}];",
        selectors.join(", ")
    )
    .unwrap();
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join(filename),
        source,
    )
    .unwrap();
}
