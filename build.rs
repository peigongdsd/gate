//! Compile the exact site that the target binary will use. A build dependency
//! keeps the compiler on the build host even for cross-compilation.
#[allow(dead_code, unused_imports, unused_macros)]
#[path = "src/index.rs"]
mod index;
#[allow(dead_code)]
#[path = "src/model.rs"]
mod model;
#[path = "src/site.rs"]
mod site;

use gate_codegen::{Error, Kind, Rule};
use model::RouteMatch;
use std::{env, fmt::Write, fs, path::PathBuf};

fn main() {
    for file in ["src/index.rs", "src/model.rs", "src/site.rs"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let mut source = String::new();
    let mut selectors = Vec::new();
    for (i, host) in site::SITE.hosts.iter().enumerate() {
        let rules: Vec<_> = host
            .routes
            .all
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
        if prefixes.is_empty() && !rules.iter().any(|r| r.kind == Kind::Regex) {
            selectors.push("None".to_owned());
            continue;
        }
        match gate_codegen::compile(&rules, prefixes) {
            Ok(body) => {
                writeln!(
                    source,
                    "#[allow(unused_mut)]\nfn host_{i}(path: &[u8]) -> Option<RouteId> {{\n{body}}}"
                )
                .unwrap();
                selectors.push(format!("Some(host_{i})"));
            }
            Err(
                e @ (Error::Unsupported { .. }
                | Error::Automaton { .. }
                | Error::NativeTooLarge { .. }),
            ) if prefixes.is_empty() => {
                println!(
                    "cargo:warning=Gate host {} uses the original selector: {e}",
                    host.name
                );
                selectors.push("None".to_owned());
            }
            Err(e) => {
                eprintln!("{}", gate_codegen::explain(host.name, &rules, prefixes, &e));
                std::process::exit(1);
            }
        }
    }
    writeln!(
        source,
        "static SELECTORS: [Option<Selector>; crate::site::SITE.hosts.len()] = [{}];",
        selectors.join(", ")
    )
    .unwrap();
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("selectors.rs"),
        source,
    )
    .unwrap();
}
