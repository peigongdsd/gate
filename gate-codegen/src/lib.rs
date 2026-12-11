//! Compile one host's ASCII path selector. Captures, actions and policies stay
//! with the original route declaration. Only numeric IDs enter generated Rust.
mod automaton;
mod emit;
mod plan;

use std::cmp::Reverse;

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
    Invalid(String),
    Unsupported(&'static str),
    Budget(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => f.write_str(s),
            Self::Unsupported(s) => write!(f, "unsupported {s}"),
            Self::Budget(s) => write!(f, "{s} budget exceeded"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;
const MAX_STATES: usize = 4096;
const ALPHABET: usize = 128;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    winner: Option<u32>,
    next: [usize; ALPHABET],
}

fn machine(rules: &[Rule<'_>]) -> Result<Vec<State>> {
    if rules.len() > 4096 {
        return Err(Error::Budget("route count"));
    }
    // Stable sorting preserves regex declaration order. Keep original IDs.
    let mut ranked: Vec<_> = rules.iter().enumerate().collect();
    ranked.sort_by_key(|(_, r)| match r.kind {
        Kind::Exact => (0, Reverse(0)),
        Kind::Regex => (1, Reverse(0)),
        Kind::Prefix => (2, Reverse(r.path.len())),
    });
    let mut nfa = automaton::Nfa::new();
    for (id, rule) in ranked {
        nfa.add(id as u32, rule)?;
    }
    automaton::minimize(&nfa.determinize()?)
}

/// Emit the body of a safe Rust function taking ASCII bytes named path.
pub fn compile(rules: &[Rule<'_>], prefixes: &[&str]) -> Result<String> {
    let states = machine(rules)?;
    let plan = plan::Plan::new(&states, prefixes)?;
    emit::render(&plan)
}

#[cfg(test)]
mod tests;
