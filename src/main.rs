//! Compile one host's ASCII path selector. Captures, actions and policies stay
//! with the original route declaration. Only numeric IDs enter generated Rust.
mod automaton;
mod emit;
mod plan;

use std::borrow::Cow;
use std::cmp::Reverse;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Exact,
    Regex,
    Prefix,
}

#[derive(Clone, Copy, Debug)]
pub struct Rule<'a> {
    pub kind: Kind,
    pub path: &'a str,
    pub exclude: &'a [&'a str],
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// A regex that doesn't parse, or a malformed literal or table prefix.
    /// `rule` indexes the caller's rule slice when one rule is at fault.
    Invalid {
        rule: Option<usize>,
        message: String,
    },
    /// Syntax the compiler can't express.
    Unsupported { rule: usize, feature: &'static str },
    /// The automaton is too large. A table can't help: it encodes the same machine.
    Automaton { budget: &'static str, limit: usize },
    /// The Rust emitted for states outside the table prefixes is too large.
    NativeTooLarge { states: usize, limit: usize },
    /// The transition table for states inside the table prefixes is too large.
    TableTooLarge {
        states: usize,
        classes: usize,
        limit: usize,
    },
    /// More routes than one host may declare.
    TooManyRoutes { routes: usize, limit: usize },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid { message, .. } => f.write_str(message),
            Self::Unsupported { feature, .. } => write!(f, "unsupported {feature}"),
            Self::Automaton { budget, limit } => write!(f, "{budget} budget of {limit} exceeded"),
            Self::NativeTooLarge { states, limit } => {
                write!(
                    f,
                    "native selector for {states} states exceeds {limit} bytes"
                )
            }
            Self::TableTooLarge {
                states,
                classes,
                limit,
            } => write!(
                f,
                "table of {states} rows and {classes} byte classes exceeds {limit} cells"
            ),
            Self::TooManyRoutes { routes, limit } => {
                write!(f, "{routes} routes exceed the limit of {limit}")
            }
        }
    }
}

type Result<T> = std::result::Result<T, Error>;
/// Routes accepted for one virtual host.
pub const MAX_ROUTES: usize = 4096;
const MAX_STATES: usize = 65_536;
const ALPHABET: usize = 128;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct State {
    winner: Option<u32>,
    next: [usize; ALPHABET],
}

/// Percent-encode every non-ASCII byte, as Gate does for request paths.
pub fn encode(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii() {
            out.push(b as char);
        } else {
            write!(out, "%{b:02X}").unwrap();
        }
    }
    Cow::Owned(out)
}

fn machine_with(rules: &[Rule<'_>], prune: bool) -> Result<Vec<State>> {
    if rules.len() > MAX_ROUTES {
        return Err(Error::TooManyRoutes {
            routes: rules.len(),
            limit: MAX_ROUTES,
        });
    }
    // Stable sorting preserves regex declaration order. Keep original IDs.
    let mut ranked: Vec<_> = rules.iter().enumerate().collect();
    ranked.sort_by_key(|(_, r)| match r.kind {
        Kind::Exact => (0, Reverse(0)),
        Kind::Regex => (1, Reverse(0)),
        Kind::Prefix => (2, Reverse(encode(r.path).len())),
    });
    let mut nfa = automaton::Nfa::new(prune);
    for (id, rule) in ranked {
        nfa.add(id as u32, rule)?;
    }
    automaton::minimize(&nfa.determinize()?)
}

fn machine(rules: &[Rule<'_>]) -> Result<Vec<State>> {
    machine_with(rules, true)
}

/// Emit the body of a safe Rust function taking ASCII bytes named path.
pub fn compile(rules: &[Rule<'_>], prefixes: &[&str]) -> Result<String> {
    let states = machine(rules)?;
    let plan = plan::Plan::new(&states, prefixes)?;
    emit::render(&plan)
}

/// Explain a compile failure for one virtual host in terms of its NixOS options.
pub fn explain(host: &str, rules: &[Rule<'_>], prefixes: &[&str], e: &Error) -> String {
    let option = format!("services.gate.virtualHosts.{host:?}.routing.tablePrefixes");
    let describe = |i: usize| match rules.get(i) {
        Some(r) if r.kind == Kind::Regex => format!("pattern {:?}", r.path),
        Some(r) => format!("location {:?}", r.path),
        None => format!("route {i}"),
    };
    let mut m = format!("Gate cannot compile the routes of virtual host {host:?}.\n");
    match e {
        Error::NativeTooLarge { states, limit } => {
            let mib = limit / (1024 * 1024);
            if prefixes.is_empty() {
                writeln!(
                    m,
                    "  The native selector for {states} DFA states exceeds {mib} MiB of generated Rust."
                )
            } else {
                writeln!(
                    m,
                    "  The native part of the selector, {states} DFA states outside the listed \
                     table prefixes, still exceeds {mib} MiB of generated Rust."
                )
            }
            .unwrap();
            writeln!(
                m,
                "  Compile the whole host as a lookup table:\n    {option} = [ \"/\" ];"
            )
            .unwrap();
            if prefixes.is_empty() {
                m.push_str("  or list only its largest subtrees, for example [ \"/api\" ].\n");
            } else {
                m.push_str("  or add more subtrees to the list.\n");
            }
        }
        Error::TableTooLarge {
            states,
            classes,
            limit,
        } => {
            writeln!(
                m,
                "  The lookup table would need {states} rows of {} cells, more than the limit of \
                 {limit} cells.\n  tablePrefixes cannot reduce this further. Reduce the number of \
                 routes on this host or split them across hosts.",
                classes + 1
            )
            .unwrap();
        }
        Error::Automaton { budget, limit }
            if matches!(*budget, "prefix trie" | "partition states") =>
        {
            writeln!(
                m,
                "  The listed table prefixes exceed the {budget} budget of {limit}.\n  Use fewer \
                 or shorter entries in {option}, or [ \"/\" ] for the whole host."
            )
            .unwrap();
        }
        Error::Automaton { budget, limit } => {
            writeln!(
                m,
                "  Building the route automaton exceeded the {budget} budget of {limit}.\n  \
                 tablePrefixes cannot help: a table encodes the same automaton."
            )
            .unwrap();
            let patterns: Vec<_> = rules.iter().filter(|r| r.kind == Kind::Regex).collect();
            if !patterns.is_empty() {
                m.push_str("  The host's patterns:\n");
                for r in patterns.iter().take(10) {
                    writeln!(m, "    {:?}", r.path).unwrap();
                }
                if patterns.len() > 10 {
                    writeln!(m, "    … and {} more", patterns.len() - 10).unwrap();
                }
                m.push_str(
                    "  Patterns without ^, or that can match in the middle of a path, are the \
                     usual cause.\n  Anchor them with ^, or replace them with locations and \
                     excludePrefix.\n",
                );
            } else {
                m.push_str(
                    "  Reduce the number of locations on this host or split them across hosts.\n",
                );
            }
        }
        Error::Unsupported { rule, feature } => {
            writeln!(
                m,
                "  The {} uses a {feature}, which Gate's route compiler does not support.\n  \
                 Spell the boundary out instead. For example, write ^/word(?:[^A-Za-z0-9_]|$) \
                 instead of ^/word\\b.",
                describe(*rule)
            )
            .unwrap();
        }
        Error::Invalid {
            rule: Some(rule),
            message,
        } => writeln!(m, "  The {} is invalid: {message}", describe(*rule)).unwrap(),
        Error::Invalid {
            rule: None,
            message,
        } => writeln!(m, "  {message}").unwrap(),
        Error::TooManyRoutes { routes, limit } => writeln!(
            m,
            "  The host declares {routes} routes. The limit is {limit} per virtual host. Split \
             them across hosts."
        )
        .unwrap(),
    }
    m
}

mod study;
fn main() {
    study::go()
}
