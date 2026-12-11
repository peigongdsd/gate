use super::{compile, machine, Error, Kind::*, Rule};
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
            if r.exclude.iter().any(|p| path.starts_with(p)) {
                continue;
            }
            match r.kind {
                Exact if path == r.path => return Some(i as u32),
                Regex if pattern.is_none() && regexes[i].as_ref().unwrap().is_match(path) => {
                    pattern = Some(i);
                }
                Prefix
                    if path.strip_prefix(r.path).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with('/') || r.path.ends_with('/')
                    }) && prefix.is_none_or(|(n, _)| n < r.path.len()) =>
                {
                    prefix = Some((r.path.len(), i));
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
        r"(?i)K",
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
    assert!(matches!(attempt("["), Err(Error::Invalid(_))));
    assert!(matches!(attempt(r"^/word\b"), Err(Error::Unsupported(_))));
    assert!(matches!(attempt("a{1000000}"), Err(Error::Budget(_))));
    let names: Vec<_> = ('a'..='n').map(|c| c.to_string()).collect();
    let rules: Vec<_> = names.iter().map(|s| rule(Regex, s)).collect();
    assert!(matches!(
        compile(&rules, &[]),
        Err(Error::Budget("DFA states"))
    ));
    for bad in [
        "", "ap", "/ap/", "/a//b", "/.", "/a/../b", "/a?b", "/a%2fb", "/ä",
    ] {
        assert!(
            matches!(compile(&[], &[bad]), Err(Error::Invalid(_))),
            "{bad}"
        );
    }
}
