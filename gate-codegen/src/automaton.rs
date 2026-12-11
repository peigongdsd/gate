//! Thompson NFA followed by subset construction. A state's output is the
//! route that wins if the request path ends at this boundary.
use super::{encode, Error, Kind, Result, Rule, State, ALPHABET, MAX_STATES};
use regex_syntax::hir::{Class, Hir, HirKind as H, Look};
use std::collections::{BTreeMap, BTreeSet, HashMap};
type Id = usize;

pub(super) const NFA_NODES: usize = 262_144;
pub(super) const NFA_EDGES: usize = 1_048_576;
pub(super) const SUBSET_WORK: usize = 200_000_000;
pub(super) const MINIMIZE_WORK: usize = 200_000_000;

#[derive(Clone, Copy)]
enum Edge {
    Always,
    Start,
    End,
    Bytes(u128),
}

// The part of a rule that created a node. Pruning uses it to discard nodes
// of rules that can no longer win. Root 0 and shared literal trie nodes have
// no owner and are never pruned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Main,
    Exclusion,
}

struct Predicate {
    id: u32,
    accept: Id,
    exclusions: Vec<Id>,
}

pub(super) struct Nfa {
    remaining: usize,
    edges: Vec<Vec<(Edge, Id)>>,
    owner: Vec<Option<(usize, Part)>>,
    // Predicates in priority order. A lower index wins.
    tags: Vec<Predicate>,
    trie: Option<Id>,
    children: HashMap<(Id, u8), Id>,
    current: Option<(usize, Part)>,
    rule: usize,
    prune: bool,
}

fn bit(b: u8) -> u128 {
    if b >= 128 {
        0
    } else {
        1u128 << b
    }
}

// Reusable visit marks keep closures proportional to the active set rather
// than to the whole NFA.
struct Marks {
    seen: Vec<u32>,
    epoch: u32,
}

impl Marks {
    fn next(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.seen.fill(0);
            self.epoch = 0;
        }
        self.epoch += 1;
        self.epoch
    }
}

impl Nfa {
    pub fn new(prune: bool) -> Self {
        Self {
            edges: vec![vec![(Edge::Bytes(u128::MAX), 0)]],
            owner: vec![None],
            remaining: NFA_EDGES,
            tags: Vec::new(),
            trie: None,
            children: HashMap::new(),
            current: None,
            rule: 0,
            prune,
        }
    }

    /// Add rules in priority order. `id` is the rule's index in the caller's slice.
    pub fn add(&mut self, id: u32, rule: &Rule<'_>) -> Result<()> {
        let tag = self.tags.len();
        self.rule = id as usize;
        self.current = Some((tag, Part::Main));
        let accept = match rule.kind {
            Kind::Regex => {
                if !rule.path.is_ascii() {
                    return Err(Error::Invalid {
                        rule: Some(self.rule),
                        message: format!(
                            "pattern {:?} contains non-ASCII characters, but Gate matches \
                             percent-encoded paths; write {:?}",
                            rule.path,
                            encode(rule.path)
                        ),
                    });
                }
                self.predicate(rule.path)?
            }
            Kind::Exact | Kind::Prefix => self.literal(rule)?,
        };
        self.current = Some((tag, Part::Exclusion));
        let exclusions = rule
            .exclude
            .iter()
            .map(|s| self.predicate(&format!(r"\A{}", regex_syntax::escape(&encode(s)))))
            .collect::<Result<_>>()?;
        self.current = None;
        self.tags.push(Predicate {
            id,
            accept,
            exclusions,
        });
        Ok(())
    }

    // Literal locations share one anchored byte trie. Only the accept node
    // belongs to the rule, so common prefixes cost one node and one edge.
    fn literal(&mut self, rule: &Rule<'_>) -> Result<Id> {
        let path = encode(rule.path);
        if !path.starts_with('/') {
            return Err(Error::Invalid {
                rule: Some(self.rule),
                message: format!("location {:?} must start with /", rule.path),
            });
        }
        let owner = self.current.take();
        let root = match self.trie {
            Some(root) => root,
            None => {
                let root = self.node()?;
                self.edge(0, Edge::Start, root)?;
                self.trie = Some(root);
                root
            }
        };
        let mut at = root;
        for &b in path.as_bytes() {
            at = match self.children.get(&(at, b)) {
                Some(&child) => child,
                None => {
                    let child = self.node()?;
                    self.edge(at, Edge::Bytes(bit(b)), child)?;
                    self.children.insert((at, b), child);
                    child
                }
            };
        }
        self.current = owner;
        let accept = self.node()?;
        self.edge(accept, Edge::Bytes(!0), accept)?;
        match rule.kind {
            Kind::Exact => self.edge(at, Edge::End, accept)?,
            Kind::Prefix if path.ends_with('/') => self.edge(at, Edge::Always, accept)?,
            _ => {
                self.edge(at, Edge::End, accept)?;
                self.edge(at, Edge::Bytes(bit(b'/')), accept)?;
            }
        }
        Ok(accept)
    }

    fn node(&mut self) -> Result<Id> {
        if self.edges.len() >= NFA_NODES {
            return Err(Error::Automaton {
                budget: "NFA nodes",
                limit: NFA_NODES,
            });
        }
        self.edges.push(vec![]);
        self.owner.push(self.current);
        Ok(self.edges.len() - 1)
    }

    fn edge(&mut self, a: Id, e: Edge, b: Id) -> Result<()> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Automaton {
            budget: "NFA edges",
            limit: NFA_EDGES,
        })?;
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
            // Routed paths never contain line breaks, so multiline anchors
            // are the same as the plain ones.
            H::Look(Look::Start | Look::StartLF | Look::StartCRLF) => self.edge(from, Start, to)?,
            H::Look(Look::End | Look::EndLF | Look::EndCRLF) => self.edge(from, End, to)?,
            H::Look(_) => {
                return Err(Error::Unsupported {
                    rule: self.rule,
                    feature: "word boundary (\\b or \\B)",
                })
            }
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
        let h = regex_syntax::parse(s).map_err(|e| Error::Invalid {
            rule: Some(self.rule),
            message: e.to_string(),
        })?;
        self.emit(&h, 0, end)?;
        // Once this expression has matched, longer strings also match unless an EOI assertion was required.
        self.edge(end, Edge::Bytes(!0), end)?;
        Ok(end)
    }

    fn closure(&self, marks: &mut Marks, mut nodes: Vec<Id>, start: bool, end: bool) -> Vec<Id> {
        let epoch = marks.next();
        let mut out = vec![];
        while let Some(i) = nodes.pop() {
            if std::mem::replace(&mut marks.seen[i], epoch) == epoch {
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

    // Accept and exclusion-accept nodes loop on every byte, so once one of
    // them is active it stays active. If a rule has matched, cannot be
    // excluded any more and outranks other rules, those rules can never win.
    // Dropping their nodes keeps the subsets close to the minimal machine.
    fn prune(&self, set: Vec<Id>) -> Vec<Id> {
        if !self.prune {
            return set;
        }
        let n = self.tags.len();
        let mut accepted = vec![false; n];
        let mut excluded = vec![false; n];
        let mut pending = vec![false; n];
        let is_marker = |t: usize, v: Id| self.tags[t].exclusions.contains(&v);
        for &v in &set {
            match self.owner[v] {
                Some((t, Part::Main)) if v == self.tags[t].accept => accepted[t] = true,
                Some((t, Part::Exclusion)) if is_marker(t, v) => excluded[t] = true,
                Some((t, Part::Exclusion)) => pending[t] = true,
                _ => (),
            }
        }
        let dominator = (0..n).find(|&t| accepted[t] && !excluded[t] && !pending[t]);
        set.into_iter()
            .filter(|&v| match self.owner[v] {
                None => true,
                Some((t, _)) if dominator.is_some_and(|p| t > p) => false,
                // Keep the exclusion marker: root 0 restarts the rule's main
                // expression on every byte, and the marker keeps it excluded.
                Some((t, part)) if excluded[t] => part == Part::Exclusion && is_marker(t, v),
                Some(_) => true,
            })
            .collect()
    }

    pub fn determinize(&self) -> Result<Vec<State>> {
        let mut marks = Marks {
            seen: vec![0; self.edges.len()],
            epoch: 0,
        };
        // Root 0 loops on every byte, so unanchored searches restart at every boundary.
        let init = self.prune(self.closure(&mut marks, vec![0], true, false));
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
            if work > SUBSET_WORK {
                return Err(Error::Automaton {
                    budget: "subset construction",
                    limit: SUBSET_WORK,
                });
            }
            let at_end = self.closure(&mut marks, active.clone(), i == 0, true);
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
                let dest = self.prune(self.closure(&mut marks, dst, false, false));
                let key = (false, dest);
                next[b] = if let Some(&id) = intern.get(&key) {
                    id
                } else {
                    let id = states.len();
                    if id >= MAX_STATES {
                        return Err(Error::Automaton {
                            budget: "DFA states",
                            limit: MAX_STATES,
                        });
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
    let mut work = MINIMIZE_WORK;
    loop {
        work = work.checked_sub(rows.len()).ok_or(Error::Automaton {
            budget: "DFA minimization",
            limit: MINIMIZE_WORK,
        })?;
        let mut classes = HashMap::new();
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
