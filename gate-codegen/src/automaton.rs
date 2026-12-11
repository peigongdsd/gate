//! Thompson NFA followed by subset construction. A state's output is the
//! route that wins if the request path ends at this boundary.
use super::{Error, Kind, Result, Rule, State, ALPHABET, MAX_STATES};
use regex_syntax::hir::{Class, Hir, HirKind as H, Look};
use std::collections::{BTreeMap, BTreeSet};
type Id = usize;
#[derive(Clone, Copy)]
enum Edge {
    Always,
    Start,
    End,
    Bytes(u128),
}
struct Predicate {
    id: u32,
    accept: Id,
    exclusions: Vec<Id>,
}
pub(super) struct Nfa {
    remaining: usize,
    edges: Vec<Vec<(Edge, Id)>>,
    tags: Vec<Predicate>,
}
fn bit(b: u8) -> u128 {
    if b >= 128 {
        0
    } else {
        1u128 << b
    }
}
impl Nfa {
    pub fn new() -> Self {
        Self {
            edges: vec![vec![(Edge::Bytes(u128::MAX), 0)]],
            remaining: 32768,
            tags: Vec::new(),
        }
    }
    pub fn add(&mut self, id: u32, rule: &Rule<'_>) -> Result<()> {
        let p = rule.path;
        let expr = match rule.kind {
            Kind::Exact => format!(r"\A{}\z", regex_syntax::escape(p)),
            Kind::Prefix if p.ends_with('/') => format!(r"\A{}", regex_syntax::escape(p)),
            Kind::Prefix => format!(r"\A{}(?:/|\z)", regex_syntax::escape(p)),
            Kind::Regex => p.to_owned(),
        };
        let accept = self.predicate(&expr)?;
        let exclusions = rule
            .exclude
            .iter()
            .map(|s| self.predicate(&format!(r"\A{}", regex_syntax::escape(s))))
            .collect::<Result<_>>()?;
        self.tags.push(Predicate {
            id,
            accept,
            exclusions,
        });
        Ok(())
    }
    fn node(&mut self) -> Result<Id> {
        if self.edges.len() >= 8192 {
            return Err(Error::Budget("NFA nodes"));
        }
        self.edges.push(vec![]);
        Ok(self.edges.len() - 1)
    }
    fn edge(&mut self, a: Id, e: Edge, b: Id) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(Error::Budget("NFA edges"))?;
        self.edges[a].push((e, b));
        Ok(())
    }
    fn emit(&mut self, h: &Hir, from: Id, to: Id) -> Result<()> {
        use Edge::*;
        match h.kind() {
            H::Empty => self.edge(from, Always, to)?,
            H::Literal(l) => {
                let mut a = from;
                for &b in l.0.iter() {
                    let c = self.node()?;
                    self.edge(a, Bytes(bit(b)), c)?;
                    a = c;
                }
                self.edge(a, Always, to)?;
            }
            H::Class(class) => {
                let mut mask = 0;
                for b in 0..=127u8 {
                    let ok = match class {
                        Class::Unicode(c) => c
                            .ranges()
                            .iter()
                            .any(|r| r.start() <= b as char && b as char <= r.end()),
                        Class::Bytes(c) => {
                            c.ranges().iter().any(|r| r.start() <= b && b <= r.end())
                        }
                    };
                    if ok {
                        mask |= bit(b);
                    }
                }
                self.edge(from, Bytes(mask), to)?;
            }
            H::Look(Look::Start) => self.edge(from, Start, to)?,
            H::Look(Look::End) => self.edge(from, End, to)?,
            H::Look(_) => return Err(Error::Unsupported("word boundary or multiline assertion")),
            H::Capture(c) => self.emit(&c.sub, from, to)?,
            H::Concat(v) => {
                let mut a = from;
                for h in v {
                    let c = self.node()?;
                    self.emit(h, a, c)?;
                    a = c;
                }
                self.edge(a, Always, to)?;
            }
            H::Alternation(v) => {
                for h in v {
                    self.emit(h, from, to)?;
                }
            }
            H::Repetition(r) => {
                let mut a = from;
                for _ in 0..r.min {
                    let c = self.node()?;
                    self.emit(&r.sub, a, c)?;
                    a = c;
                }
                if let Some(end) = r.max {
                    for _ in r.min..end {
                        self.edge(a, Always, to)?;
                        let c = self.node()?;
                        self.emit(&r.sub, a, c)?;
                        a = c;
                    }
                } else {
                    // A private loop header keeps repeated alternatives from crossing into their siblings.
                    let header = self.node()?;
                    self.edge(a, Always, header)?;
                    let tail = self.node()?;
                    self.emit(&r.sub, header, tail)?;
                    self.edge(tail, Always, header)?;
                    a = header;
                }
                self.edge(a, Always, to)?;
            }
        }
        Ok(())
    }
    fn predicate(&mut self, s: &str) -> Result<Id> {
        let end = self.node()?;
        let h = regex_syntax::parse(s).map_err(|e| Error::Invalid(e.to_string()))?;
        self.emit(&h, 0, end)?;
        // Once this expression has matched, longer strings also match unless an EOI assertion was required.
        self.edge(end, Edge::Bytes(!0), end)?;
        Ok(end)
    }
    fn closure(&self, mut nodes: Vec<Id>, start: bool, end: bool) -> Vec<Id> {
        let mut visited = vec![false; self.edges.len()];
        let mut out = vec![];
        while let Some(i) = nodes.pop() {
            if std::mem::replace(&mut visited[i], true) {
                continue;
            }
            out.push(i);
            for &(edge, j) in &self.edges[i] {
                match edge {
                    Edge::Always => nodes.push(j),
                    Edge::Start if start => nodes.push(j),
                    Edge::End if end => nodes.push(j),
                    _ => (),
                }
            }
        }
        out.sort_unstable();
        out
    }
    pub fn determinize(&self) -> Result<Vec<State>> {
        // Root 0 loops on every byte, so unanchored searches restart at every boundary.
        let init = self.closure(vec![0], true, false);
        let mut intern = BTreeMap::from([((true, init.clone()), 0)]);
        let mut states = vec![init];
        let mut rows = vec![];
        let tests = self
            .edges
            .iter()
            .flatten()
            .filter_map(|(e, _)| {
                if let Edge::Bytes(m) = e {
                    Some(*m)
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>();
        let mut classes = BTreeMap::new();
        let repr: Vec<usize> = (0..ALPHABET)
            .map(|b| {
                *classes
                    .entry(
                        tests
                            .iter()
                            .map(|m| m & bit(b as u8) != 0)
                            .collect::<Vec<_>>(),
                    )
                    .or_insert(b)
            })
            .collect();
        let mut work = 0usize;
        while rows.len() < states.len() {
            let i = rows.len();
            let active = states[i].clone();
            work += active
                .iter()
                .map(|&j| self.edges[j].len() + 1)
                .sum::<usize>()
                * classes.len();
            if work > 50_000_000 {
                return Err(Error::Budget("subset construction"));
            }
            let at_end = self.closure(active.clone(), i == 0, true);
            let has = |v: &Id| at_end.binary_search(v).is_ok();
            let winner = self
                .tags
                .iter()
                .find(|p| has(&p.accept) && !p.exclusions.iter().any(has))
                .map(|p| p.id);
            let mut next = [0; ALPHABET];
            for b in 0..ALPHABET {
                let rep = repr[b];
                if rep < b {
                    next[b] = next[rep];
                    continue;
                }
                let mut dst = vec![];
                for &a in &active {
                    for &(e, j) in &self.edges[a] {
                        if let Edge::Bytes(m) = e {
                            if m & bit(b as u8) != 0 {
                                dst.push(j)
                            }
                        }
                    }
                }
                let dest = self.closure(dst, false, false);
                let key = (false, dest);
                next[b] = if let Some(&id) = intern.get(&key) {
                    id
                } else {
                    let id = states.len();
                    if id >= MAX_STATES {
                        return Err(Error::Budget("DFA states"));
                    }
                    states.push(key.1.clone());
                    intern.insert(key, id);
                    id
                };
            }
            rows.push(State { winner, next })
        }
        Ok(rows)
    }
}

// Refine by output and successor class. First occurrence order keeps the
// initial state at zero and makes the generated program deterministic.
pub(super) fn minimize(rows: &[State]) -> Result<Vec<State>> {
    let mut group = vec![0; rows.len()];
    let mut work = 1_000_000usize;
    loop {
        work = work
            .checked_sub(rows.len())
            .ok_or(Error::Budget("DFA minimization"))?;
        let mut classes = BTreeMap::new();
        let mut reduced = vec![];
        let ids = rows
            .iter()
            .map(|r| {
                let row = State {
                    winner: r.winner,
                    next: r.next.map(|s| group[s]),
                };
                *classes.entry(row.clone()).or_insert_with(|| {
                    reduced.push(row);
                    reduced.len() - 1
                })
            })
            .collect::<Vec<_>>();
        if ids == group {
            verify(rows, &reduced, &ids);
            return Ok(reduced);
        }
        group = ids;
    }
}

// A total output-preserving map that commutes with every transition
// proves the two machines agree on all inputs, including empty suffixes.
pub(super) fn verify(source: &[State], target: &[State], map: &[usize]) {
    assert_eq!(map[0], 0);
    for (i, r) in source.iter().enumerate() {
        let t = &target[map[i]];
        assert_eq!(r.winner, t.winner);
        assert_eq!(r.next.map(|s| map[s]), t.next);
    }
}
