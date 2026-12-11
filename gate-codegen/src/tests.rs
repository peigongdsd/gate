use super::{compile, encode, explain, machine, machine_with, Error, Kind::*, Rule, State};
use regex::Regex as ReferenceRegex;
use std::{fmt::Write, fs, process::Command};

fn rule(kind: super::Kind, path: &str) -> Rule<'_> {
    Rule {
        kind,
        path,
        exclude: &[],
    }
}

// A deliberately simple reference. It shares neither the NFA lowering nor
// the compiler's priority sort and evaluates the original regexes directly.
fn reference<'a>(rules: &'a [Rule<'a>]) -> impl Fn(&str) -> Option<u32> + 'a {
    let regexes: Vec<_> = rules
        .iter()
        .map(|r| (r.kind == Regex).then(|| ReferenceRegex::new(r.path).unwrap()))
        .collect();
    move |path| {
        let mut prefix: Option<(usize, usize)> = None;
        let mut pattern = None;
        for (i, r) in rules.iter().enumerate() {
            if r.exclude.iter().any(|p| path.starts_with(&*encode(p))) {
                continue;
            }
            let literal = encode(r.path);
            match r.kind {
                Exact if path == literal => return Some(i as u32),
                Regex if pattern.is_none() && regexes[i].as_ref().unwrap().is_match(path) => {
                    pattern = Some(i);
                }
                Prefix
                    if path.strip_prefix(&*literal).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with('/') || literal.ends_with('/')
                    }) && prefix.is_none_or(|(n, _)| n < literal.len()) =>
                {
                    prefix = Some((literal.len(), i));
                }
                _ => {}
            }
        }
        pattern.or(prefix.map(|(_, i)| i)).map(|i| i as u32)
    }
}

#[test]
fn emitted_rust_agrees_with_the_reference() {
    let rules = [
        Rule {
            exclude: &["/miss"],
            ..rule(Prefix, "/")
        },
        rule(Prefix, "/api"),
        Rule {
            exclude: &["/api/raw"],
            ..rule(Prefix, "/api/")
        },
        rule(Exact, "/ap/fixed"),
        Rule {
            exclude: &["/api/pass"],
            ..rule(Exact, "/api/pass")
        },
        Rule {
            exclude: &["/ap/no"],
            ..rule(Regex, r"(?i)end$")
        },
        rule(Regex, r"^/(?:ap|api)/(?P<item>[a-z]+)$"),
        rule(Regex, r"^/(?:ap|api)(?:/\d{1,3})?$"),
        rule(Regex, r"p/(?:x*|a+b?)/\w+"),
        rule(Regex, r"^/assets/[a-z.]+$"),
        rule(Regex, r"^/long/abcdefghijklmnopqrstuvwxyz$"),
    ];
    let select = reference(&rules);
    let mut cases = String::new();
    for stem in [
        "", "/", "/a", "/ap", "/ap/", "/api", "/api/", "/api/raw", "/ap/no", "/assets/", "/x/ap/",
        "/miss", "/long/",
    ] {
        for item in [
            "",
            "/",
            "fixed",
            "pass",
            "end",
            "END",
            "noend",
            "12",
            "1234",
            "x",
            "ab",
            "rawhide",
            "a.txt",
            "abcdefghijklmnopqrstuvwxyz",
        ] {
            for tail in [
                "", "/", "/item", "/a", "/end", "end", "-extra", "/12", "/x/z",
            ] {
                let path = format!("{stem}{item}{tail}");
                writeln!(cases, "{} {path}", select(&path).map_or(-1, i64::from)).unwrap();
            }
        }
    }
    // Compile the actual generated functions, including the dispatch loop,
    // compressed columns, terminal tags and native-to-table continuations.
    let mut src = String::from("#![allow(unused_mut)]\nstruct RouteId(u32);\n");
    for (name, prefixes) in [
        ("native", &[][..]),
        ("hybrid", &["/ap", "/assets", "/ap/fixed", "/ap"][..]),
        ("table", &["/"][..]),
    ] {
        let body = compile(&rules, prefixes).unwrap();
        writeln!(
            src,
            "fn {name}(path: &[u8]) -> Option<RouteId> {{ {body} }}"
        )
        .unwrap();
    }
    src.push_str(
        r#"
        fn main() {
            for case in include_str!("cases").lines() {
                let (expected, path) = case.split_once(' ').unwrap();
                for select in [native, hybrid, table] {
                    assert_eq!(select(path.as_bytes()).map_or(-1, |id| i64::from(id.0)),
                               expected.parse::<i64>().unwrap(), "{path:?}");
                }
            }
        }
    "#,
    );
    let dir = std::env::temp_dir().join(format!("gate-codegen-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("cases"), cases).unwrap();
    fs::write(dir.join("probe.rs"), src).unwrap();
    let compiled = Command::new("rustc")
        .current_dir(&dir)
        .args(["--edition=2021", "probe.rs"])
        .status()
        .unwrap();
    assert!(compiled.success());
    let status = Command::new(dir.join("probe")).status().unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert!(status.success());
}

#[test]
fn assertions_nullable_loops_and_ascii_projection() {
    for expression in [
        r"^$",
        r"$^",
        r"^a?$",
        r"(^a|b*)+c$",
        r"x*|a",
        r"a{0,2}b+",
        r"(ab*|ca)+",
        r"(?i)\x{212A}",
        r"(?-u:[a-z])",
        r"\p{Greek}|\d",
        r"[^\s/]",
        r"(?s:a.*)$",
    ] {
        let regex = ReferenceRegex::new(expression).unwrap();
        let states = machine(&[rule(Regex, expression)]).unwrap();
        for stem in ["", "a", "ab", "abb", "abca", "ba", "cc", "abc/", "xyz\n"] {
            for b in 0..128u8 {
                let input = format!("{stem}{}", char::from(b));
                for path in [stem, input.as_str()] {
                    let q = path
                        .bytes()
                        .fold(0, |q, byte| states[q].next[byte as usize]);
                    assert_eq!(
                        states[q].winner.is_some(),
                        regex.is_match(path),
                        "{expression:?} on {path:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn decline_the_entire_machine_when_a_rule_cannot_compile() {
    let attempt = |s: &str| compile(&[rule(Prefix, "/"), rule(Regex, s)], &[]);
    assert!(matches!(
        attempt("["),
        Err(Error::Invalid { rule: Some(1), .. })
    ));
    assert!(matches!(
        attempt(r"^/word\b"),
        Err(Error::Unsupported { rule: 1, .. })
    ));
    assert!(matches!(
        attempt(r"^/word\B"),
        Err(Error::Unsupported { .. })
    ));
    assert!(matches!(
        attempt("a{1000000}"),
        Err(Error::Automaton { .. })
    ));
    // An unanchored window of 17 bytes needs a state per combination.
    assert!(matches!(
        attempt("a[ab]{16}$"),
        Err(Error::Automaton { .. })
    ));
    assert!(matches!(
        attempt("^/café$"),
        Err(Error::Invalid { rule: Some(1), message }) if message.contains("\"^/caf%C3%A9$\"")
    ));
    for bad in [
        "", "ap", "/ap/", "/a//b", "/.", "/a/../b", "/a?b", "/a%2fb", "/a b",
    ] {
        assert!(
            matches!(compile(&[], &[bad]), Err(Error::Invalid { rule: None, .. })),
            "{bad}"
        );
    }
    let many: Vec<_> = (0..=super::MAX_ROUTES)
        .map(|_| rule(Regex, "^/x$"))
        .collect();
    assert!(matches!(
        compile(&many, &[]),
        Err(Error::TooManyRoutes { .. })
    ));
}

// Walk a machine. Paths are ASCII by construction.
fn run(states: &[State], path: &str) -> Option<u32> {
    states[path
        .bytes()
        .fold(0, |q, byte| states[q].next[byte as usize])]
    .winner
}

#[test]
fn multiline_anchors_equal_plain_ones_on_paths() {
    let plain = machine(&[rule(Regex, "^/a$"), rule(Prefix, "/")]).unwrap();
    let multi = machine(&[rule(Regex, "(?m)^/a$"), rule(Prefix, "/")]).unwrap();
    assert!(equivalent(&plain, &multi));
}

#[test]
fn non_ascii_literals_match_their_encoded_form() {
    let rules = [
        rule(Prefix, "/"),
        rule(Prefix, "/café"),
        rule(Exact, "/ü"),
        Rule {
            exclude: &["/café/ö"],
            ..rule(Prefix, "/docs")
        },
    ];
    let states = machine(&rules).unwrap();
    assert_eq!(run(&states, "/caf%C3%A9"), Some(1));
    assert_eq!(run(&states, "/caf%C3%A9/x"), Some(1));
    assert_eq!(run(&states, "/caf%C3%A9x"), Some(0));
    assert_eq!(run(&states, "/%C3%BC"), Some(2));
    assert_eq!(run(&states, "/docs/x"), Some(3));
    let body = compile(&rules, &["/café"]).unwrap();
    assert!(body.contains("fn table"));
    assert_eq!(encode("/a b"), "/a b");
    assert_eq!(encode("/€"), "/%E2%82%AC");
}

// Two machines agree if every pair of states reachable together has the same
// answer. Minimized machines may number their states differently.
fn equivalent(a: &[State], b: &[State]) -> bool {
    let mut seen = std::collections::HashSet::from([(0, 0)]);
    let mut work = vec![(0, 0)];
    while let Some((x, y)) = work.pop() {
        if a[x].winner != b[y].winner {
            return false;
        }
        for byte in 0..super::ALPHABET {
            let pair = (a[x].next[byte], b[y].next[byte]);
            if seen.insert(pair) {
                work.push(pair);
            }
        }
    }
    true
}

#[test]
fn pruning_preserves_every_answer() {
    const LITERALS: [&str; 8] = ["/", "/a", "/a/", "/a/b", "/ab", "/b", "/a/bc", "/b/a"];
    const PATTERNS: [&str; 10] = [
        "a",
        "b$",
        "^/a",
        "/b",
        "^/a/[a-z]+$",
        "(?i)B",
        "x*",
        "^/(a|b)/",
        "a.b",
        r"/\d+",
    ];
    const EXCLUDES: [&[&str]; 4] = [&[], &["/a/b"], &["/b", "/ab"], &["/a"]];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    let probes: Vec<String> = [
        "", "/", "/a", "/a/", "/a/b", "/ab", "/b", "/b/a", "/a/bc", "/x",
    ]
    .iter()
    .flat_map(|s| {
        ["", "/", "b", "/b", "B", "/1", "ab", "x", "/a/b"].map(move |t| format!("{s}{t}"))
    })
    .collect();
    for _ in 0..400 {
        let mut used = std::collections::HashSet::new();
        let rules: Vec<Rule<'_>> = (0..1 + next(6))
            .filter_map(|_| {
                let exclude = EXCLUDES[next(EXCLUDES.len())];
                match next(3) {
                    0 => Some(Rule {
                        exclude,
                        ..rule(Regex, PATTERNS[next(PATTERNS.len())])
                    }),
                    k => {
                        let path = LITERALS[next(LITERALS.len())];
                        // NixOS attribute names make literal paths unique.
                        used.insert(path).then_some(Rule {
                            exclude,
                            ..rule(if k == 1 { Exact } else { Prefix }, path)
                        })
                    }
                }
            })
            .collect();
        let pruned = machine_with(&rules, true).unwrap();
        let full = machine_with(&rules, false).unwrap();
        assert!(equivalent(&pruned, &full), "{rules:?}");
        let select = reference(&rules);
        for path in &probes {
            assert_eq!(run(&pruned, path), select(path), "{rules:?} on {path:?}");
        }
    }
}

#[test]
fn sticky_patterns_stay_small() {
    let names: Vec<_> = (0..14).map(|i| format!("/x{i}y")).collect();
    let mut rules = vec![rule(Prefix, "/")];
    rules.extend(names.iter().map(|s| rule(Regex, s)));
    let states = machine(&rules).unwrap();
    assert!(states.len() < 200, "{} states", states.len());
}

fn literal_host(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("/svc{}/v{}/resource-{i}", i % 16, i % 3))
        .collect()
}

#[test]
fn literal_hosts_scale_to_the_route_limit() {
    let paths = literal_host(super::MAX_ROUTES);
    let rules: Vec<_> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| rule(if i % 4 == 0 { Prefix } else { Exact }, p))
        .collect();
    let started = std::time::Instant::now();
    let table = compile(&rules, &["/"]);
    eprintln!(
        "{} literal routes as a table: {:?} in {:?}",
        rules.len(),
        table.as_ref().map(String::len),
        started.elapsed()
    );
    assert!(table.is_ok());
    for n in [512, 1024] {
        let started = std::time::Instant::now();
        let native = compile(&rules[..n], &[]);
        eprintln!(
            "{n} literal routes, native: {:?} in {:?}",
            native.as_ref().map(String::len),
            started.elapsed()
        );
        assert!(
            matches!(native, Ok(_) | Err(Error::NativeTooLarge { .. })),
            "{native:?}"
        );
    }
}

#[test]
fn explanations_name_the_fix() {
    let rules = [
        rule(Prefix, "/"),
        rule(Regex, r"^/word\b"),
        rule(Regex, "a"),
    ];
    let host = "app.example.net";
    let native = Error::NativeTooLarge {
        states: 3812,
        limit: 4 << 20,
    };
    let m = explain(host, &rules, &[], &native);
    assert!(m.contains("app.example.net") && m.contains("3812") && m.contains("4 MiB"));
    assert!(m.contains(
        r#"services.gate.virtualHosts."app.example.net".routing.tablePrefixes = [ "/" ];"#
    ));
    assert!(m.contains(r#"[ "/api" ]"#));
    assert!(explain(host, &rules, &["/api"], &native).contains("add more subtrees"));
    let m = explain(
        host,
        &rules,
        &[],
        &Error::Automaton {
            budget: "DFA states",
            limit: 65536,
        },
    );
    assert!(m.contains("tablePrefixes cannot help") && m.contains(r#""^/word\\b""#));
    let m = explain(
        host,
        &rules,
        &[],
        &Error::Unsupported {
            rule: 1,
            feature: "word boundary (\\b or \\B)",
        },
    );
    assert!(m.contains(r#"pattern "^/word\\b""#) && m.contains("(?:[^A-Za-z0-9_]|$)"));
    let m = explain(
        host,
        &rules,
        &[],
        &Error::TableTooLarge {
            states: 9,
            classes: 3,
            limit: 10,
        },
    );
    assert!(m.contains("cannot reduce this further"));
    let m = explain(
        host,
        &rules,
        &[],
        &Error::TooManyRoutes {
            routes: 5000,
            limit: 4096,
        },
    );
    assert!(m.contains("5000") && m.contains("4096"));
}
