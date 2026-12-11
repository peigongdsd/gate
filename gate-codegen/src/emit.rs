//! Both backends consume the same verified plan. All transitions use safe Rust.
use super::{plan::Plan, Error, Result, ALPHABET};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Generated Rust for the native part of one host's selector.
pub(super) const SOURCE_LIMIT: usize = 4 * 1024 * 1024;
/// Cells in the transition table of one host's selector.
pub(super) const TABLE_CELL_LIMIT: usize = 4 * 1024 * 1024;

fn native_states(plan: &Plan) -> usize {
    plan.table.iter().filter(|&&t| !t).count()
}

fn too_large(plan: &Plan) -> Error {
    Error::NativeTooLarge {
        states: native_states(plan),
        limit: SOURCE_LIMIT,
    }
}

fn terminal(plan: &Plan, i: usize) -> bool {
    plan.states[i].next.iter().all(|&s| s == i)
}

fn answer(plan: &Plan, i: usize) -> String {
    match plan.states[i].winner {
        None => "None".to_string(),
        Some(id) => format!("Some(RouteId({id}))"),
    }
}

// The table contains the union of all requested residual machines. A row
// stores pre-multiplied successor offsets followed by its end-of-input result.
fn table(plan: &Plan, src: &mut String) -> Result<Vec<usize>> {
    let ids: Vec<_> = (0..plan.states.len()).filter(|&i| plan.table[i]).collect();
    let mut offsets = vec![0; plan.states.len()];
    if ids.is_empty() {
        return Ok(offsets);
    }
    let mut columns = BTreeMap::new();
    let mut representatives = vec![];
    let mut class = [0u8; 256];
    for (b, key) in class[..ALPHABET].iter_mut().enumerate() {
        let column = ids
            .iter()
            .map(|&i| plan.states[i].next[b])
            .collect::<Vec<_>>();
        *key = *columns.entry(column).or_insert_with(|| {
            representatives.push(b);
            (representatives.len() - 1) as u8
        });
    }
    let width = columns.len();
    if ids.len() * (width + 1) > TABLE_CELL_LIMIT {
        return Err(Error::TableTooLarge {
            states: ids.len(),
            classes: width,
            limit: TABLE_CELL_LIMIT,
        });
    }
    for (row, &id) in ids.iter().enumerate() {
        offsets[id] = row * (width + 1);
    }
    let (ty, tag) = if ids.len() * (width + 1) <= 32768 {
        ("u16", 1usize << 15)
    } else {
        ("u32", 1usize << 31)
    };
    let encode = |i: usize| plan.states[i].winner.map_or(0, |id| id as usize + 1);
    let mut cells = Vec::new();
    for i in ids {
        for &b in &representatives {
            let target = plan.states[i].next[b];
            assert!(plan.table[target]);
            cells.push(if terminal(plan, target) {
                tag + encode(target)
            } else {
                offsets[target]
            });
        }
        cells.push(encode(i));
    }
    let n = cells.len();
    writeln!(
        src,
        r#"fn table(path: &[u8], mut row: usize) -> Option<RouteId> {{
        static CLASS: [u8; 256] = {class:?};
        static DATA: [{ty}; {n}] = {cells:?};
        for &byte in path {{
            row = DATA[row + CLASS[byte as usize] as usize] as usize;
            if row >= {tag} {{
                return ((row - {tag}) as u32).checked_sub(1).map(RouteId);
            }}
        }}
        (DATA[row + {width}] as u32).checked_sub(1).map(RouteId)
    }}"#
    )
    .unwrap();
    Ok(offsets)
}

struct Native<'a> {
    plan: &'a Plan,
    offsets: Vec<usize>,
    shared: Vec<bool>,
    pending: BTreeSet<usize>,
    // Where the native code starts in the output. The table comes first.
    base: usize,
}

impl Native<'_> {
    // A transition to a shared state rejoins the dispatcher. Inline only
    // single-predecessor chains, with bounded nesting for rustc.
    fn transition(&mut self, src: &mut String, target: usize, depth: usize) -> Result<()> {
        if self.plan.table[target] {
            writeln!(
                src,
                "return table(bytes.as_slice(), {});",
                self.offsets[target]
            )
            .unwrap();
        } else if terminal(self.plan, target) {
            writeln!(src, "return {};", answer(self.plan, target)).unwrap();
        } else if self.shared[target] || depth >= 12 {
            self.pending.insert(target);
            writeln!(src, "state = {target}; continue;").unwrap();
        } else {
            self.block(src, target, depth + 1)?;
        }
        Ok(())
    }
    fn block(&mut self, src: &mut String, i: usize, depth: usize) -> Result<()> {
        if src.len() - self.base > SOURCE_LIMIT {
            return Err(too_large(self.plan));
        }
        writeln!(
            src,
            "let Some(&byte) = bytes.next() else {{ return {}; }}; match byte {{",
            answer(self.plan, i)
        )
        .unwrap();
        let mut groups = BTreeMap::<usize, Vec<usize>>::new();
        for (b, &to) in self.plan.states[i].next.iter().enumerate() {
            groups.entry(to).or_default().push(b);
        }
        let default = *groups.iter().max_by_key(|(_, v)| v.len()).unwrap().0;
        groups.remove(&default);
        for (dest, keys) in groups {
            let mut j = 0;
            while j < keys.len() {
                if j > 0 {
                    src.push('|');
                }
                let start = keys[j];
                write!(src, "{start}").unwrap();
                while j + 1 < keys.len() && keys[j + 1] == keys[j] + 1 {
                    j += 1;
                }
                if keys[j] != start {
                    write!(src, "..={}", keys[j]).unwrap();
                }
                j += 1;
            }
            src.push_str(" => {\n");
            self.transition(src, dest, depth)?;
            src.push_str("}\n");
        }
        src.push_str("_ => {\n");
        self.transition(src, default, depth)?;
        src.push_str("}\n}\n");
        Ok(())
    }
}

pub(super) fn render(plan: &Plan) -> Result<String> {
    let mut src = String::new();
    let offsets = table(plan, &mut src)?;
    let base = src.len();
    if plan.table[0] {
        src.push_str("table(path, 0)\n");
    } else {
        let mut shared = vec![false; plan.states.len()];
        let mut seen = vec![false; plan.states.len()];
        shared[0] = true;
        for (i, s) in plan.states.iter().enumerate() {
            for &t in s.next.iter().collect::<BTreeSet<_>>() {
                shared[t] |= i == t || seen[t];
                seen[t] = true;
            }
        }
        let mut native = Native {
            plan,
            offsets,
            shared,
            pending: BTreeSet::from([0]),
            base,
        };
        let mut emitted = BTreeSet::new();
        src.push_str(
            "let mut bytes = path.iter(); let mut state = 0usize;\nloop { match state {\n",
        );
        while let Some(i) = native.pending.pop_first() {
            if !emitted.insert(i) {
                continue;
            }
            writeln!(src, "{i} => {{").unwrap();
            native.block(&mut src, i, 0)?;
            src.push_str("}\n");
        }
        src.push_str("_ => unreachable!(),\n} }\n");
    }
    if src.len() - base > SOURCE_LIMIT {
        return Err(too_large(plan));
    }
    Ok(src)
}
