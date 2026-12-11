//! Partition the machine by input history, never by the spelling of a regex
//! or by marking a shared DFA state as belonging to a particular prefix.
use super::{automaton, encode, Error, Result, State, MAX_STATES};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Tracking(usize),
    Native,
    Table,
}

#[derive(Default)]
struct Trie {
    children: BTreeMap<u8, usize>,
    terminal: bool,
}
impl Trie {
    fn build(prefixes: &[&str]) -> Result<Vec<Self>> {
        let mut nodes = vec![Trie::default()];
        // Sort parents before children so redundant hints consume no trie budget.
        for path in prefixes.iter().copied().collect::<BTreeSet<_>>() {
            // Non-ASCII bytes are allowed and matched in their percent-encoded
            // form, like literal locations. A literal % would be ambiguous.
            if !path.bytes().all(|b| {
                !b.is_ascii() || (b.is_ascii_graphic() && !matches!(b, b'?' | b'%' | b'#' | b'\\'))
            }) || !path.starts_with('/')
                || (path != "/"
                    && path[1..]
                        .split('/')
                        .any(|s| matches!(s, "" | "." | ".." | "_gate")))
            {
                return Err(Error::Invalid {
                    rule: None,
                    message: format!("invalid table prefix {path:?}"),
                });
            }
            if path == "/" {
                nodes[0].terminal = true;
                continue;
            }
            // /ap ends at its own EOI or a slash, never inside /api.
            let mut i = 0;
            for b in encode(path).bytes().chain([b'/']) {
                if nodes[i].terminal {
                    break;
                }
                let next = nodes.len();
                i = *nodes[i].children.entry(b).or_insert(next);
                if i == next {
                    if next >= MAX_STATES {
                        return Err(Error::Automaton {
                            budget: "prefix trie",
                            limit: MAX_STATES,
                        });
                    }
                    nodes.push(Trie::default());
                }
            }
            nodes[i].terminal = true;
        }
        Ok(nodes)
    }
}

impl Stage {
    fn at(trie: &[Trie], i: usize) -> Self {
        if trie[i].terminal {
            Self::Table
        } else if trie[i].children.is_empty() {
            Self::Native
        } else {
            Self::Tracking(i)
        }
    }
    fn step(self, trie: &[Trie], b: u8) -> Self {
        match self {
            Self::Tracking(i) => trie[i]
                .children
                .get(&b)
                .map_or(Self::Native, |&j| Self::at(trie, j)),
            _ => self,
        }
    }
}

pub(super) struct Plan {
    pub states: Vec<State>,
    pub table: Vec<bool>,
}

impl Plan {
    pub fn new(dfa: &[State], prefixes: &[&str]) -> Result<Self> {
        let trie = Trie::build(prefixes)?;
        let root = (0, Stage::at(&trie, 0));
        let mut keys = vec![root];
        let mut ids = BTreeMap::from([(root, 0)]);
        let mut states = Vec::new();
        while states.len() < keys.len() {
            let (q, stage) = keys[states.len()];
            let mut row = dfa[q].clone();
            for (b, target) in row.next.iter_mut().enumerate() {
                let pair = (*target, stage.step(&trie, b as u8));
                *target = *ids.entry(pair).or_insert_with(|| {
                    keys.push(pair);
                    keys.len() - 1
                });
            }
            if keys.len() > MAX_STATES * 3 {
                return Err(Error::Automaton {
                    budget: "partition states",
                    limit: MAX_STATES * 3,
                });
            }
            states.push(row);
        }
        // Projection back to the original machine must preserve every
        // transition and end-of-input answer, including across a handoff.
        automaton::verify(
            &states,
            dfa,
            &keys.iter().map(|&(q, _)| q).collect::<Vec<_>>(),
        );
        let table = keys.iter().map(|&(_, s)| s == Stage::Table).collect();
        Ok(Self { states, table })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundary_depends_on_history_even_when_every_state_is_merged() {
        let dfa = [State {
            winner: Some(7),
            next: [0; crate::ALPHABET],
        }];
        let plan = Plan::new(&dfa, &["/ap/nested", "/ap", "/v1/orders", "/ap"]).unwrap();
        let enters =
            |p: &str| plan.table[p.bytes().fold(0, |i, b| plan.states[i].next[b as usize])];
        for p in ["/ap/", "/ap/nested/item", "/v1/orders/42"] {
            assert!(enters(p), "{p}")
        }
        // EOI at the boundary is a constant. Only descendants enter the table.
        for p in [
            "/",
            "/a",
            "/ap",
            "/api",
            "/api/x",
            "/ap-1/x",
            "/v1/orders2/42",
            "/x/ap/",
        ] {
            assert!(!enters(p), "{p}")
        }
        assert!(Plan::new(&dfa, &["/", "/api"]).unwrap().table[0]);
        assert!(!Plan::new(&dfa, &[]).unwrap().table[0]);
    }
}
