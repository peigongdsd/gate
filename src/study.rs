//! Design experiment. Never linked to Gate. The fixture stores only patterns and templates.
use crate::{Kind, Rule};
use regex::Regex;
use regex_automata::{
    nfa::thompson::{State::*, NFA},
    util::{look::Look as L, primitives::StateID},
};
use std::collections::{HashMap, HashSet};
const NIL: usize = usize::MAX;
const HERE: usize = NIL - 1;
type Thread = (StateID, Vec<usize>);
struct Track {
    id: usize,
    n: NFA,
    slots: Vec<usize>,
    re: Regex,
    order: Vec<usize>,
}
fn step(t: &Track, threads: &[Thread], start: bool, b: Option<u8>) -> Vec<Thread> {
    let mut stack = threads.iter().rev().cloned().collect::<Vec<_>>();
    let mut seen = HashSet::new();
    let mut dst = vec![];
    while let Some((pc, mut v)) = stack.pop() {
        if !seen.insert(pc) {
            continue;
        }
        let next = match t.n.state(pc) {
            Fail => None,
            Match { .. } => {
                dst.push((pc, v));
                break;
            }
            Look { look, next } => match look {
                L::Start | L::StartLF | L::StartCRLF => start,
                L::End | L::EndLF | L::EndCRLF => b.is_none(),
                _ => unreachable!(),
            }
            .then_some(*next),
            Capture { slot, next, .. } => {
                if let Some(i) = t.slots.iter().position(|&s| s == slot.as_usize()) {
                    v[i] = HERE
                }
                Some(*next)
            }
            Union { alternates } => {
                for &a in alternates.iter().rev() {
                    stack.push((a, v.clone()))
                }
                None
            }
            BinaryUnion { alt1, alt2 } => {
                stack.push((*alt2, v.clone()));
                Some(*alt1)
            }
            ByteRange { trans } => {
                if b.is_some_and(|b| trans.matches_byte(b)) {
                    dst.push((trans.next, v))
                }
                continue;
            }
            Sparse(ts) => {
                if let Some(a) = b.and_then(|b| ts.matches_byte(b)) {
                    dst.push((a, v))
                }
                continue;
            }
            Dense(ts) => {
                if let Some(a) = b.and_then(|b| ts.matches_byte(b)) {
                    dst.push((a, v))
                }
                continue;
            }
        };
        if let Some(a) = next {
            stack.push((a, v))
        }
    }
    dst
}
use regex_automata::{util::interpolate, PatternID};
type Row = Vec<(usize, Vec<usize>)>;
type End = (Option<u32>, Vec<usize>);
const ASCII: std::ops::RangeInclusive<u8> = 33..=126;
#[derive(Clone, Debug)]
enum Piece {
    Text(String),
    Ref(usize),
}
fn template(n: &NFA, t: &str) -> (Vec<usize>, Vec<Piece>) {
    let info = n.group_info();
    let pid = PatternID::ZERO;
    let mut order = vec![];
    let mut pieces = vec![];
    let mut text = String::new();
    interpolate::string(
        t,
        |g, lit| {
            if info.slots(pid, g).is_none() {
                return;
            }
            if !lit.is_empty() {
                pieces.push(Piece::Text(std::mem::take(lit)))
            }
            let k = order.iter().position(|&x| x == g).unwrap_or_else(|| {
                order.push(g);
                order.len() - 1
            });
            pieces.push(Piece::Ref(k));
        },
        |name| info.to_index(pid, name),
        &mut text,
    );
    if !text.is_empty() {
        pieces.push(Piece::Text(text))
    }
    (order, pieces)
}
fn make(id: usize, p: &str, order: Vec<usize>) -> Track {
    let n = NFA::new(p).unwrap();
    let slots = order
        .iter()
        .flat_map(|&g| {
            let (a, b) = n.group_info().slots(PatternID::ZERO, g).unwrap();
            [a, b]
        })
        .collect();
    Track {
        id,
        n,
        slots,
        order,
        re: Regex::new(p).unwrap(),
    }
}
#[derive(Default, Debug)]
struct Stats {
    hosts: usize,
    cases: usize,
    wins: usize,
    spans: usize,
    missing: usize,
    empty: usize,
    templates: usize,
    pruned: usize,
    swaps: usize,
    handoffs: usize,
    states: usize,
    symbolic: usize,
    split_checks: usize,
}
fn load(x: usize, r: &[usize], p: usize) -> usize {
    match x {
        NIL => NIL,
        HERE => p,
        _ => r[x],
    }
}
fn verify(rules: &[Rule], ts: &[Track], cases: &[String], report: bool, stats: &mut Stats) {
    stats.hosts += 1;
    let m = crate::machine(rules).unwrap();
    assert!(rules.len() < 64);
    let mut live = m
        .iter()
        .map(|r| r.winner.map_or(0u64, |w| 1 << w))
        .collect::<Vec<_>>();
    loop {
        let mut diff = false;
        for (i, r) in m.iter().enumerate() {
            for &j in &r.next {
                let v = live[i] | live[j];
                diff |= v != live[i];
                live[i] = v
            }
        }
        if !diff {
            break;
        }
    }
    let init = (
        0usize,
        true,
        ts.iter()
            .map(|t| vec![(t.n.start_unanchored(), vec![NIL; t.slots.len()])])
            .collect::<Vec<_>>(),
    );
    let mut qs = vec![init.clone()];
    let mut ids = HashMap::from([(init, 0)]);
    let mut rows = vec![];
    let mut finals = vec![];
    let mut maxreg = 0;
    while rows.len() < qs.len() {
        let (q, start, sets) = qs[rows.len()].clone();
        let mut row = vec![];
        let winner = m[q].winner;
        let mut out = vec![];
        for (t, set) in ts.iter().zip(&sets) {
            if winner == Some(t.id as u32) {
                let e = step(t, set, start, None);
                assert_eq!(e.len(), 1, "fail with {} state {q}", t.re.as_str());
                out = e[0].1.clone();
            }
        }
        finals.push((winner, out));
        for b in 0..128u8 {
            let dst = m[q].next[b as usize];
            let mut regs = vec![];
            let mut sets2 = vec![];
            for (t, set) in ts.iter().zip(&sets) {
                let mut s = if live[dst] & (1 << t.id) == 0 {
                    vec![]
                } else {
                    step(t, set, start, Some(b))
                };
                for (_, v) in &mut s {
                    for x in v {
                        if *x != NIL {
                            *x = regs.iter().position(|r| r == x).unwrap_or_else(|| {
                                regs.push(*x);
                                regs.len() - 1
                            });
                        }
                    }
                }
                sets2.push(s);
            }
            maxreg = maxreg.max(regs.len());
            let key = (dst, false, sets2);
            let k = *ids.entry(key.clone()).or_insert_with(|| {
                qs.push(key);
                qs.len() - 1
            });
            row.push((k, regs));
        }
        rows.push(row);
        assert!(rows.len() < 10000);
    }
    if report {
        println!(
            "{} rules, {} tracked, {} DFA, {} TDFA before minimization, {} max registers",
            rules.len(),
            ts.len(),
            m.len(),
            rows.len(),
            maxreg
        );
    }
    let mut needed = vec![vec![false; maxreg]; rows.len()];
    for (i, (_, out)) in finals.iter().enumerate() {
        for &v in out {
            if v < maxreg {
                needed[i][v] = true
            }
        }
    }
    loop {
        let mut change = false;
        for (i, row) in rows.iter().enumerate() {
            for (j, ops) in row {
                for (k, &v) in ops.iter().enumerate() {
                    if needed[*j][k] && v < maxreg && !needed[i][v] {
                        needed[i][v] = true;
                        change = true
                    }
                }
            }
        }
        if !change {
            break;
        }
    }
    let rename = |i: usize, v: usize| {
        if v >= maxreg {
            v
        } else {
            assert!(needed[i][v]);
            needed[i][..v].iter().filter(|&&a| a).count()
        }
    };
    for (i, row) in rows.iter_mut().enumerate() {
        for (j, ops) in row {
            *ops = ops
                .iter()
                .enumerate()
                .filter(|(k, _)| needed[*j][*k])
                .map(|(_, &v)| rename(i, v))
                .collect();
        }
        for v in &mut finals[i].1 {
            *v = rename(i, *v)
        }
    }
    if report {
        println!(
            "max live {}",
            needed
                .iter()
                .map(|row| row.iter().filter(|&&a| a).count())
                .max()
                .unwrap()
        );
    }
    let mut map = vec![0; rows.len()];
    loop {
        let mut seen = HashMap::new();
        let mut next = vec![];
        for (i, row) in rows.iter().enumerate() {
            let n = seen.len();
            next.push(
                *seen
                    .entry((
                        &finals[i],
                        row.iter()
                            .map(|(j, regs)| (map[*j], regs))
                            .collect::<Vec<_>>(),
                    ))
                    .or_insert(n),
            );
        }
        if next == map {
            if report {
                println!("{} reduced", seen.len());
            }
            break;
        }
        map = next
    }

    let mut repr = vec![0; map.iter().max().unwrap() + 1];
    for (i, &j) in map.iter().enumerate() {
        repr[j] = i;
    }
    for (i, &j) in map.iter().enumerate() {
        assert_eq!(finals[i], finals[repr[j]]);
        for b in 0..128 {
            let (a, v) = &rows[i][b];
            let (c, w) = &rows[repr[j]][b];
            assert_eq!((map[*a], v), (map[*c], w));
        }
    }

    let mut rows = repr
        .iter()
        .map(|&i| {
            rows[i]
                .iter()
                .map(|(d, prog)| (map[*d], prog.clone()))
                .collect::<Row>()
        })
        .collect::<Vec<_>>();
    let mut finals = repr.iter().map(|&i| finals[i].clone()).collect::<Vec<_>>();

    let fault = std::env::var("TDFA_FAULT").unwrap_or_default();
    if report {
        let mut at = 0;
        for b in b"/10.0.0-abc/doc/" {
            at = rows[at][*b as usize].0;
        }
        assert_eq!(finals[at].0, Some(7));
        if fault == "finish" {
            finals[at].1[1] = finals[at].1[0];
        }
        if fault == "transfer" {
            rows[at][b'x' as usize].1[0] = HERE;
        }
    }
    let mut projected = HashSet::new();
    let mut todo = vec![(0, 0)];
    while let Some((x, y)) = todo.pop() {
        if !projected.insert((x, y)) {
            continue;
        }
        assert_eq!(m[x].winner, finals[y].0);
        for b in 0..128 {
            todo.push((m[x].next[b], rows[y][b].0))
        }
    }
    stats.states += rows.len();
    let mut universal = 0;
    for t in ts {
        universal += symbolic(t, &rows, &finals);
    }
    stats.symbolic += universal;
    if report {
        println!("paired symbolic states {universal}");
    }
    let terminal = rows
        .iter()
        .enumerate()
        .map(|(s, row)| {
            ASCII.clone().all(|b| {
                let (d, p) = &row[b as usize];
                *d == s && (fault == "early" || p.iter().copied().eq(0..p.len()))
            })
        })
        .collect::<Vec<_>>();
    // Model the current plan splitter by lifting each reduced row to a plain DFA.
    let skel = rows
        .iter()
        .enumerate()
        .map(|(i, row)| crate::State {
            winner: finals[i].0,
            next: std::array::from_fn(|b| row[b].0),
        })
        .collect::<Vec<_>>();
    let hints = [
        "/a",
        "/ap",
        "/doc",
        "/10.0.0-abc",
        "/cache/files",
        "/web-apps",
    ];
    let split = crate::plan::Plan::new(&skel, &hints).unwrap();
    let mut qmap = vec![None; split.states.len()];
    let mut queue = vec![(0, 0)];
    while let Some((s, q)) = queue.pop() {
        if let Some(old) = qmap[s] {
            assert_eq!(q, old);
            continue;
        }
        qmap[s] = Some(q);
        for b in 0..128 {
            queue.push((split.states[s].next[b], rows[q][b].0));
        }
    }
    // Flatten transitions into columns (dest, transfer). Independently check them before interpreting.
    let mut group = HashMap::new();
    let mut columns = vec![];
    let mut class = vec![];
    for b in 0..128 {
        let col = split
            .states
            .iter()
            .enumerate()
            .map(|(s, row)| (row.next[b], rows[qmap[s].unwrap()][b].1.clone()))
            .collect::<Row>();
        let k = *group.entry(col.clone()).or_insert_with(|| {
            columns.push(col);
            columns.len() - 1
        });
        class.push(k);
    }

    if report && fault == "handoff" {
        'find: for col in &mut columns {
            for (s, (d, ops)) in col.iter_mut().enumerate() {
                if !split.table[s] && split.table[*d] && !ops.is_empty() {
                    ops.clear();
                    break 'find;
                }
            }
        }
    }
    for i in 0..split.states.len() {
        for b in 0..128 {
            let (j, p) = &columns[class[b]][i];
            assert_eq!((qmap[*j].unwrap(), p.clone()), rows[qmap[i].unwrap()][b]);
            stats.split_checks += 1;
        }
    }
    let refs = rules
        .iter()
        .map(|r| (r.kind == Kind::Regex).then(|| Regex::new(r.path).unwrap()))
        .collect::<Vec<_>>();
    let reference = |s: &str| {
        let mut pat = None;
        let mut pre = None;
        let mut len = 0;
        for (i, r) in rules.iter().enumerate() {
            if r.exclude.iter().any(|x| s.starts_with(*x)) {
                continue;
            }
            match r.kind {
                Kind::Exact if s == r.path => return Some(i as u32),
                Kind::Regex if pat.is_none() && refs[i].as_ref().unwrap().is_match(s) => {
                    pat = Some(i as u32)
                }
                Kind::Prefix
                    if r.path.len() > len
                        && s.strip_prefix(r.path).is_some_and(|tail| {
                            r.path.ends_with('/') || tail.is_empty() || tail.starts_with('/')
                        }) =>
                {
                    len = r.path.len();
                    pre = Some(i as u32)
                }
                _ => (),
            }
        }
        pat.or(pre)
    };
    for s in cases {
        stats.cases += 1;
        let mut i = 0;
        let mut regs = vec![];
        let mut early = None;
        let mut k = 0;
        let mut table_regs = vec![];
        let finish = |i: usize, regs: &[usize]| {
            (
                finals[i].0,
                finals[i]
                    .1
                    .iter()
                    .map(|&op| load(op, regs, s.len()))
                    .collect::<Vec<_>>(),
            )
        };
        for (pos, b) in s.bytes().enumerate() {
            if terminal[i] && early.is_none() {
                early = Some(finish(i, &regs));
                stats.pruned += 1
            }
            let (j, ops) = &rows[i][b as usize];
            if ops
                .windows(2)
                .any(|w| w[0] != HERE && w[1] != HERE && w[0] > w[1])
            {
                stats.swaps += 1;
            }
            regs = ops.iter().map(|&op| load(op, &regs, pos)).collect();
            i = *j;
            let (l, p) = &columns[class[b as usize]][k];
            if split.table[k] {
                assert!(split.table[*l])
            } else if split.table[*l] {
                stats.handoffs += 1;
            }

            if fault == "sequential" {
                table_regs.resize(table_regs.len().max(p.len()), NIL);
                for (k, &op) in p.iter().enumerate() {
                    table_regs[k] = load(op, &table_regs, pos)
                }
                table_regs.truncate(p.len());
            } else {
                table_regs = p.iter().map(|&op| load(op, &table_regs, pos)).collect();
            }
            k = *l;

            assert_eq!(table_regs, regs);
            assert_eq!(qmap[k], Some(i));
        }
        let result = finish(i, &regs);
        if let Some(a) = early {
            assert_eq!(a, result, "early {s:?}")
        }
        assert_eq!(reference(s), result.0, "route {s:?}");
        if let Some(t) = ts.iter().find(|t| Some(t.id as u32) == result.0) {
            stats.wins += 1;
            let caps = t.re.captures(s).unwrap();
            for (&g, pair) in t.order.iter().zip(result.1.chunks_exact(2)) {
                stats.spans += 1;
                let span = if pair[0] == NIL {
                    assert_eq!(pair[1], NIL);
                    stats.missing += 1;
                    None
                } else {
                    if pair[0] == pair[1] {
                        stats.empty += 1;
                    }
                    assert!(pair[0] <= pair[1] && pair[1] <= s.len());
                    Some(pair[0]..pair[1])
                };
                assert_eq!(
                    span,
                    caps.get(g).map(|m| m.range()),
                    "captures {} {s:?} #{g}",
                    t.re
                );
            }
        }
    }
}
// Separately model first-match Pike search with an explicit new start per
// boundary and a saved match, instead of the unanchored NFA and a sticky accept.
#[derive(Default, Clone, Hash, Eq, PartialEq)]
struct Ref {
    active: Vec<Thread>,
    best: Option<Vec<usize>>,
}
fn oracle(t: &Track, st: &Ref, zero: bool, b: Option<u8>) -> Ref {
    fn visit(
        t: &Track,
        pc: StateID,
        v: &mut [usize],
        zero: bool,
        eoi: bool,
        visited: &mut HashSet<StateID>,
        front: &mut Vec<Thread>,
    ) {
        if !visited.insert(pc) {
            return;
        }
        let mut push = |next, v: &mut [usize]| visit(t, next, v, zero, eoi, visited, front);
        match t.n.state(pc) {
            Union { alternates } => {
                for &pc in alternates.iter() {
                    push(pc, v)
                }
            }
            BinaryUnion { alt1, alt2 } => {
                push(*alt1, v);
                push(*alt2, v)
            }
            Look { look, next } => {
                let sample = if zero {
                    if eoi {
                        ""
                    } else {
                        "a"
                    }
                } else if eoi {
                    "a"
                } else {
                    "aa"
                };
                if t.n
                    .look_matcher()
                    .matches(*look, sample.as_bytes(), usize::from(!zero))
                {
                    push(*next, v)
                }
            }
            Capture { next, slot, .. } => {
                let k = slot.as_usize();
                let old = v[k];
                v[k] = HERE;
                push(*next, v);
                v[k] = old
            }
            _ => front.push((pc, v.to_vec())),
        }
    }
    let mut front = vec![];
    let mut seen = HashSet::new();
    for (pc, v) in &st.active {
        visit(
            t,
            *pc,
            &mut v.clone(),
            zero,
            b.is_none(),
            &mut seen,
            &mut front,
        )
    }
    if st.best.is_none() {
        visit(
            t,
            t.n.start_anchored(),
            &mut vec![NIL; t.n.group_info().slot_len()],
            zero,
            b.is_none(),
            &mut seen,
            &mut front,
        )
    }
    let mut next = Ref {
        active: vec![],
        best: st.best.clone(),
    };
    for (pc, v) in front {
        let state = t.n.state(pc);
        if matches!(state, Match { .. }) {
            next.best = Some(v);
            break;
        }
        if let Some(c) = b {
            let p = match state {
                ByteRange { trans } => trans.matches_byte(c).then_some(trans.next),
                Sparse(ts) => ts.matches_byte(c),
                Dense(ts) => ts.matches_byte(c),
                Fail => None,
                _ => unreachable!(),
            };
            if let Some(p) = p {
                next.active.push((p, v))
            }
        }
    }
    next
}
fn symbolic(t: &Track, rows: &[Row], ends: &[End]) -> usize {
    let mut live = ends
        .iter()
        .map(|e| e.0 == Some(t.id as u32))
        .collect::<Vec<_>>();
    loop {
        let mut change = false;
        for (i, row) in rows.iter().enumerate() {
            if !live[i] && ASCII.clone().any(|b| live[row[b as usize].0]) {
                live[i] = true;
                change = true
            }
        }
        if !change {
            break;
        }
    }
    if !live[0] {
        return 0;
    }
    let mut todo = vec![(0, true, Vec::<usize>::new(), Ref::default())];
    let mut seen = HashSet::new();
    while let Some(key) = todo.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        assert!(seen.len() < 50000);
        let (i, zero, regs, st) = key;
        if ends[i].0 == Some(t.id as u32) {
            let v = oracle(t, &st, zero, None).best.unwrap();
            assert_eq!(
                t.slots.iter().map(|&g| v[g]).collect::<Vec<_>>(),
                ends[i]
                    .1
                    .iter()
                    .map(|&x| load(x, &regs, HERE))
                    .collect::<Vec<_>>(),
                "{} state {i}",
                t.re
            );
        }
        for b in ASCII.clone() {
            let (q, ops) = &rows[i][b as usize];
            if !live[*q] {
                continue;
            }
            let mut next = oracle(t, &st, zero, Some(b));
            let mut regs = ops
                .iter()
                .map(|&x| load(x, &regs, HERE))
                .collect::<Vec<_>>();
            let mut names = HashMap::new();
            for x in regs
                .iter_mut()
                .chain(next.active.iter_mut().flat_map(|(_, v)| v.iter_mut()))
                .chain(next.best.iter_mut().flatten())
            {
                if *x != NIL {
                    let k = names.len();
                    *x = *names.entry(*x).or_insert(k)
                }
            }
            let key = (*q, false, regs, next);
            if !seen.contains(&key) {
                todo.push(key)
            }
        }
    }
    seen.len()
}
fn suite() -> Vec<String> {
    let mut out = vec![];
    fn rec(p: &mut String, d: usize, out: &mut Vec<String>) {
        out.push(p.clone());
        if d > 0 {
            for c in ['a', 'b', '/'] {
                p.push(c);
                rec(p, d - 1, out);
                p.pop();
            }
        }
    }
    rec(&mut "/".to_string(), 6, &mut out);
    out.extend(
        [
            "",
            "/ap",
            "/ap/",
            "/ap/x",
            "/api",
            "/api/x",
            "/ap/a/b",
            "/ap/a/b/a",
            "/a/x",
            "/a/b",
            "/a/b/c",
            "/a%20a",
            "/a/%C3%A9",
            "/A",
            "/foo",
            "/path",
            "/a{path}",
            "/{path}",
            "/123",
            "/A/bb",
            "/aabbbbba",
            "/a/bbbbaaaa",
        ]
        .into_iter()
        .map(String::from),
    );
    out.sort();
    out.dedup();
    out
}
fn check_templates(stats: &mut Stats) {
    let p = r"^/(?P<foo>a)?(?P<bar>b*)(?P<abc>.*)$";
    let re = Regex::new(p).unwrap();
    let n = NFA::new(p).unwrap();
    let mut vals = vec![
        "$0",
        "$foo",
        "${foo}",
        "$1",
        "$$",
        "${1}a",
        "${foo",
        "$no",
        "${(bar)}",
        "$1a",
        "$1_",
        "$00",
        "${}",
        "${+1}",
        "${01}",
        "$+",
        "$3",
        "$",
        "${abc}",
        "$4",
        "$9999999999999999999999999999999",
        "$2",
        "$1$2",
        "{path}",
        "-",
        "!",
        "{pa",
        "th}",
        "中",
        "é",
        "$$$1",
        "foo",
        "$2$3",
        "$1$1",
        "$abc",
        "",
    ];
    vals.sort();
    vals.dedup();
    for a in &vals {
        for b in &vals {
            let tmpl = format!("{a}{b}");
            let (groups, pieces) = template(&n, &tmpl);
            for path in [
                "/", "/ab", "/bbb", "/a$2", "/a{path}", "/ath}", "/a${foo}", "/a{pa",
            ] {
                let caps = re.captures(path).unwrap();
                let mut out = String::new();
                for p in &pieces {
                    match p {
                        Piece::Text(s) => out.push_str(s),
                        Piece::Ref(k) => {
                            if let Some(m) = caps.get(groups[*k]) {
                                out.push_str(m.as_str())
                            }
                        }
                    }
                }
                let mut reference = String::new();
                caps.expand(&tmpl, &mut reference);
                assert_eq!(out, reference, "{tmpl:?} for {path:?}");
                assert_eq!(
                    out.replace("{path}", path),
                    reference.replace("{path}", path)
                );
                stats.templates += 1;
            }
        }
    }
}
pub fn go() {
    let office = [
(Rule {kind:Kind::Prefix, path:"/", exclude:&[]},""),
(Rule {kind:Kind::Prefix, path:"/10.0.0/", exclude:&[]},""),
(Rule {kind:Kind::Prefix, path:"/example/", exclude:&[]},""),
(Rule {kind:Kind::Prefix, path:"/wopi/", exclude:&[]},""),
(Rule {kind:Kind::Regex, path:"^/$", exclude:&[]},"/welcome/"),
(Rule {kind:Kind::Regex, path:"^/OfficeWeb(/apps/.*)$", exclude:&[]},"/10.0.0/web-apps$1"),
(Rule {kind:Kind::Regex, path:"^(/web-apps/apps/.*)$", exclude:&["/web-apps/apps/api/"]},"/10.0.0$1"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?(/(doc|downloadas)/.*)", exclude:&[]},"$2"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(document_editor_service_worker\\.js)$", exclude:&[]},"sdkjs/common/serviceworker/$2"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(sdkjs-plugins)(/.*\\.json)$", exclude:&[]},"$2$3"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(web-apps)(/.*\\.json)$", exclude:&[]},"$2$3"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(web-apps/apps/api/documents/api\\.js)$", exclude:&[]},"$2"),
(Rule {kind:Kind::Regex, path:"^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(web-apps|sdkjs|sdkjs-plugins|fonts|dictionaries)(/.*)$", exclude:&[]},"$2$3"),
(Rule {kind:Kind::Regex, path:"^(/welcome/.*)$", exclude:&[]},""),
(Rule {kind:Kind::Regex, path:"(?i)^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(info)(/.*)$", exclude:&[]},"/$2$3"),
(Rule {kind:Kind::Regex, path:"(?i)^(/[0-9]+\\.[0-9]+\\.[0-9]+[.|-]\\w+)?/(internal)(/.*)$", exclude:&[]},"/$2$3"),
(Rule {kind:Kind::Regex, path:"(?i)^(/cache/files.*)(/.*)", exclude:&[]},"$1"),
];
    let rules = office.iter().map(|(r, _)| *r).collect::<Vec<_>>();
    let mut ts = vec![];
    for (id, (r, t)) in office.iter().enumerate() {
        if !t.contains('$') {
            continue;
        }
        let (order, _) = template(&NFA::new(r.path).unwrap(), t);
        ts.push(make(id, r.path, order));
    }
    let mut cases = vec![];
    for ver in [
        "",
        "/10.0.0-abc",
        "/1.2.3.abc",
        "/4.2.1|rev",
        "/10.0.0",
        "/10.0.0-",
    ] {
        for part in [
            "doc",
            "downloadas",
            "document_editor_service_worker.js",
            "sdkjs-plugins",
            "web-apps",
            "web-apps/apps",
            "web-apps/apps/api/documents/api.js",
            "sdkjs",
            "fonts",
            "dictionaries",
            "info",
            "INTERNAL",
            "cache/files",
            "OfficeWeb/apps",
            "welcome",
            "wopi",
            "example",
            "other",
        ] {
            for tail in [
                "",
                "/",
                "/x",
                "/a/b/c",
                "/t.json",
                "/a/b.json",
                "/api/documents/api.js",
                "/src/file.js",
                "/%C3%A9",
            ] {
                cases.push(format!("{ver}/{part}{tail}"));
            }
        }
    }
    cases.sort();
    cases.dedup();
    let mut stats = Stats::default();
    verify(&rules, &ts, &cases, true, &mut stats);
    println!("Office {stats:?}");
    let mut stats = Stats::default();
    check_templates(&mut stats);
    let inputs = suite();
    let mut patterns = [
        "(a|aa)",
        "(aa|a)",
        "(a*)(a*)",
        "(a*?)(a*)",
        "^/(a|ab)(b?)$",
        "(a.*b|a)",
        "a(.*)b|a",
        "a(.*?)b|a",
        "(a|ab)*",
        "(a(b)?)+",
        "((a)?b)*",
        "(a?)*",
        "(a*?)*",
        "((a*)*)",
        "((a*?)*?)",
        "^/()$",
        "^/(a)?(b*)$",
        "^/(a*)?(b*)$",
        "((a|)*)",
        "((|a)*)",
        "(a{0,3}?)(a*)",
        "(a?){1,3}",
        "((a)?){2,}",
        "a()b",
        "()",
        "^",
        "$",
        "^/$",
        "(a$|a.)",
        "(a|a$)",
        "a(b)?|ab",
        "(a+?)$",
        "(?i)^/(A+)(.*)$",
        "/(a[^/]*)/(.*)",
        "^(/ap/.*)/(.*)$",
        "^/(?P<x>a+)(?P<rest>.*)",
        "^(.*)(/.*)$",
        "/(a*)(b+)?(/.*)?$",
        "(ab|a)b",
        "((a)|(b))*",
        "(?m)^(.*)$",
        "(?U)(a+)(a*)",
        r"^/(\w+)(/.*)?$",
        r"(?-u:(a+))",
        "(ab|aba)(aba|b)?",
        "(?:(a)|(b))*a",
        "(a|)(a*)",
        "(?P<g1>a)+(b|(a))",
        "a*(a*)b",
        "((a{1,2}){0,2}?)",
        "(a?){0,2}?b",
        "(a$|ab$|a)",
        "(a+)(b+)|a(b*)",
        "(a*)b|(a)",
        "(a.*z|a.*b|a)",
        "(a|ab)(?:ba|b)$",
        "([ab]*)/([ab]*)",
        "(/.*)?(b.*)?",
    ]
    .into_iter()
    .map(String::from)
    .collect::<Vec<_>>();
    for sub in [
        "a?", "a*", "a|b", "a|aa", "aa|a", "a|", "|a", "(a)?b", "(a)|(b)", "a*?", "(a?)?",
    ] {
        for quant in ["*", "+", "*?", "+?", "{0,2}", "{1,3}?"] {
            patterns.push(format!("^/(({sub}){quant})(a*)$"));
        }
    }
    patterns.sort();
    patterns.dedup();
    println!(
        "{} inputs per synthetic host ; {} patterns",
        inputs.len(),
        patterns.len()
    );
    for p in &patterns {
        let t = make(0, p, (0..Regex::new(p).unwrap().captures_len()).collect());
        verify(
            &[Rule {
                path: p,
                kind: Kind::Regex,
                exclude: &[],
            }],
            &[t],
            &inputs,
            false,
            &mut stats,
        );
    }
    for pats in [
        ["(b)$", "(a)", "^/((a|b).*)$"],
        ["^/((ap|api)/.*)$", "(/ap/)(.*)", "^/(a.*)"],
        ["(a.*b|a)", "^/(a*)", "(b*)$"],
        ["^/a/(b*)", "^(.*)/(.*)$", "^/(.*)"],
        ["(a+?)b", "a(b)*", "(a*)(b?)"],
    ] {
        let mut rules = pats
            .iter()
            .map(|p| Rule {
                kind: Kind::Regex,
                path: p,
                exclude: &[],
            })
            .collect::<Vec<_>>();
        rules[0].exclude = &["/a/b", "/ap/x"];
        rules.push(Rule {
            path: "/",
            kind: Kind::Prefix,
            exclude: &[],
        });
        rules.push(Rule {
            path: "/a",
            kind: Kind::Prefix,
            exclude: &["/a/b"],
        });
        rules.push(Rule {
            path: "/a/a",
            kind: Kind::Exact,
            exclude: &[],
        });
        let ts = pats
            .iter()
            .enumerate()
            .map(|(i, p)| {
                make(
                    i,
                    p,
                    (0..Regex::new(p).unwrap().captures_len()).rev().collect(),
                )
            })
            .collect::<Vec<_>>();
        verify(&rules, &ts, &inputs, false, &mut stats);
    }
    println!("synthetic {stats:?}");
}
