//! Compile Gate's sorted literal locations into a compressed byte radix tree.
//! Each node has one incoming label, a possible match, and a contiguous run
//! of children. A branch may also be the route to use if a descendant misses.
use crate::model::{Route, RouteMatch};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RouteId(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Hit {
    Miss,
    Exact(RouteId),
    Prefix(RouteId),
}

// Consecutive child keys can be indexed by subtraction. Sparse children
// stay sorted by their first byte and use binary search.
#[derive(Debug, Clone, Copy)]
struct Node {
    label: &'static [u8],
    here: Hit,
    first: u32,
    count: u16,
    key: u8,
    dense: bool,
}

const EMPTY: Node = Node {
    label: &[],
    here: Hit::Miss,
    first: 0,
    count: 0,
    key: 0,
    dense: false,
};

// Keep the generated site declarative. Each invocation gives rustc one
// concrete array size, while the request loop is shared across all hosts.
macro_rules! routes {
    ($entries:expr) => {{
        use $crate::index::{capacity, Tree};
        static ALL: &[$crate::model::Route] = $entries;
        static TREE: Tree<{ capacity(ALL) }> = Tree::build(ALL);
        TREE.index()
    }};
}
pub(crate) use routes;

// At most one terminal per literal, and at most one fewer nonterminal
// branches. The const result can be used directly as an array length.
pub const fn capacity(routes: &[Route]) -> usize {
    let mut n = 0;
    while n < routes.len() && !matches!(routes[n].matcher, RouteMatch::Regex) {
        n += 1;
    }
    (2 * n).saturating_sub(1)
}

const fn common_end(a: &[u8], b: &[u8], mut i: usize) -> usize {
    while i < a.len() && i < b.len() && a[i] == b[i] {
        i += 1;
    }
    i
}

pub struct Tree<const N: usize> {
    routes: &'static [Route],
    nodes: [Node; N],
    used: usize,
}

impl<const N: usize> Tree<N> {
    pub const fn build(routes: &'static [Route]) -> Self {
        assert!(N == capacity(routes) && N <= u32::MAX as usize);
        let n = N.div_ceil(2);
        // The renderer emits unique literal paths in byte order, then the
        // caller's regexes in declaration order. Verify before using spans.
        let mut j = 1;
        while j < n {
            let a = routes[j - 1].path.as_bytes();
            let b = routes[j].path.as_bytes();
            let k = common_end(a, b, 0);
            assert!(
                k < b.len() && (k == a.len() || a[k] < b[k]),
                "literal paths must be strictly sorted"
            );
            j += 1;
        }
        let mut r = n;
        while r < routes.len() {
            assert!(
                matches!(routes[r].matcher, RouteMatch::Regex),
                "literal after regex"
            );
            r += 1;
        }
        let mut tree = Self {
            routes,
            nodes: [EMPTY; N],
            used: 0,
        };
        if n == 0 {
            return tree;
        }
        // Scratch queue exists only during const evaluation. Each item gives
        // the half-open route interval and the number of bytes already matched.
        let mut work = [(0, 0, 0); N];
        work[0] = (0, n, 0);
        tree.used = 1;
        let mut i = 0;
        while i < tree.used {
            let (mut lo, hi, from) = work[i];
            let first = routes[lo].path.as_bytes();
            let last = routes[hi - 1].path.as_bytes();
            // Sorted paths in a span share exactly the common prefix of
            // its first and last paths. Labels may split a UTF-8 character.
            let end = common_end(first, last, from);
            assert!(end > from, "literal paths must start with /");
            let label = first.split_at(end).0.split_at(from).1;
            let mut here = Hit::Miss;
            if end == first.len() {
                let id = RouteId(lo as u32);
                here = match routes[lo].matcher {
                    RouteMatch::Exact => Hit::Exact(id),
                    RouteMatch::Prefix => Hit::Prefix(id),
                    RouteMatch::Regex => panic!("regex in literals"),
                };
                lo += 1;
            }
            let start = tree.used;
            let mut dense = true;
            let mut previous = None;
            while lo < hi {
                let begin = lo;
                let key = routes[lo].path.as_bytes()[end];
                if let Some(prev) = previous {
                    dense &= key == prev + 1;
                }
                previous = Some(key);
                lo += 1;
                while lo < hi {
                    let p = routes[lo].path.as_bytes();
                    if p[end] != key {
                        break;
                    }
                    lo += 1;
                }
                work[tree.used] = (begin, lo, end);
                tree.used += 1;
            }
            tree.nodes[i] = Node {
                label,
                here,
                key: label[0],
                first: start as u32,
                count: (tree.used - start) as u16,
                dense,
            };
            i += 1;
        }
        tree
    }

    pub const fn index(&'static self) -> Routes {
        Routes {
            all: self.routes,
            nodes: self.nodes.split_at(self.used).0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Routes {
    pub all: &'static [Route],
    nodes: &'static [Node],
}
impl Routes {
    pub fn route(&self, id: RouteId) -> &'static Route {
        &self.all[id.0 as usize]
    }

    fn child(&self, node: &Node, key: u8) -> Option<&Node> {
        if node.count == 0 {
            return None;
        }
        let start = node.first as usize;
        let children = &self.nodes[start..start + node.count as usize];
        if node.dense {
            children.get(key.checked_sub(children[0].key)? as usize)
        } else {
            let i = children
                .binary_search_by_key(&key, |child| child.key)
                .ok()?;
            Some(&children[i])
        }
    }

    // Only called on canonical paths. A surviving prefix is provisional
    // until the caller has checked the host's ordered regexes.
    pub fn lookup(&self, path: &str) -> Hit {
        let allowed = |id| !self.route(id).exclude.iter().any(|s| path.starts_with(s));
        let Some(mut node) = self.nodes.first() else {
            return Hit::Miss;
        };
        let mut rest = path.as_bytes();
        let mut best = Hit::Miss;
        while let Some(tail) = rest.strip_prefix(node.label) {
            rest = tail;
            match node.here {
                Hit::Exact(id) if rest.is_empty() && allowed(id) => return node.here,
                Hit::Prefix(id)
                    if (rest.is_empty() || rest[0] == b'/' || node.label.ends_with(b"/"))
                        && allowed(id) =>
                {
                    best = node.here
                }
                _ => (),
            }
            let Some(&key) = rest.first() else { break };
            let Some(child) = self.child(node, key) else {
                break;
            };
            node = child;
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::{Hit, RouteId, Routes};
    use crate::model::{
        Action, Route,
        RouteMatch::{self, Exact, Prefix, Regex},
    };

    const fn route(
        path: &'static str,
        matcher: RouteMatch,
        exclude: &'static [&'static str],
    ) -> Route {
        Route {
            path,
            matcher,
            exclude,
            action: Action::Return(204),
            signed: "",
            nginx_key: false,
            pass_authorization: false,
            drop_headers: &[],
            origin_up: "",
            networks: &[],
            req_headers: &[],
            res_headers: &[],
            cross: false,
            origin_policy: "default",
            max_body: 0,
            strict_cookies: false,
            websocket: false,
            policy: None,
            api: false,
        }
    }

    // Independent linear oracle for the literal part of Gate's routing rules.
    fn reference(routes: &[Route], path: &str) -> Hit {
        let mut best = Hit::Miss;
        let mut longest = 0;
        for (i, r) in routes.iter().enumerate() {
            if r.exclude.iter().any(|s| path.starts_with(s)) {
                continue;
            }
            let id = RouteId(i as u32);
            if r.matcher == Exact && r.path == path {
                return Hit::Exact(id);
            }
            if r.matcher == Prefix
                && r.path.len() > longest
                && path.strip_prefix(r.path).is_some_and(|tail| {
                    tail.is_empty() || tail.starts_with('/') || r.path.ends_with('/')
                })
            {
                best = Hit::Prefix(id);
                longest = r.path.len();
            }
        }
        best
    }

    #[test]
    fn static_index_agrees_with_linear_selection() {
        static CASES: Routes = crate::index::routes!(&[
            route("/", Prefix, &["/missing"]),
            route("/a", Prefix, &[]),
            route("/a-b", Exact, &[]),
            route("/a/", Prefix, &["/a/raw"]),
            route("/a/b", Exact, &["/a/b"]),
            route("/a/b/c", Prefix, &[]),
            route("/a/raw/item", Exact, &[]),
            route("/app", Exact, &[]),
            route("/b", Prefix, &[]),
            route("/c", Prefix, &[]),
            route("/x/0", Prefix, &[]),
            route("/x/1", Prefix, &[]),
            route("/x/2", Exact, &[]),
            route("/é", Prefix, &[]),
            route("/ê", Exact, &[]),
            route("^/a", Regex, &[]),
        ]);
        // Include sparse and dense branches, non-segment siblings, partial
        // UTF-8 edge labels, exact exclusions, and nested prefix fallbacks.
        for base in
            CASES
                .all
                .iter()
                .map(|r| r.path)
                .chain(["/missing", "/x/", "/a/raw", "/a/rawmore"])
        {
            for (end, _) in base.char_indices().skip(1).chain([(base.len(), ' ')]) {
                for tail in [
                    "", "/", "/b", "/c", "/child", "-", "0", "1", "2", "3", "z", "ë",
                ] {
                    let path = format!("{}{tail}", &base[..end]);
                    assert_eq!(CASES.lookup(&path), reference(CASES.all, &path), "{path}");
                }
            }
        }
    }

    #[test]
    fn no_literals_or_one_compressed_path() {
        static EMPTY: Routes = crate::index::routes!(&[]);
        static PATTERNS: Routes = crate::index::routes!(&[route("^/", Regex, &[])]);
        static ONE: Routes = crate::index::routes!(&[route("/only/path", Prefix, &[])]);
        assert_eq!(EMPTY.lookup("/"), Hit::Miss);
        assert_eq!(PATTERNS.lookup("/"), Hit::Miss);
        assert_eq!(ONE.lookup("/only"), Hit::Miss);
        assert_eq!(ONE.lookup("/only/pathology"), Hit::Miss);
        assert_eq!(ONE.lookup("/only/path/sub"), Hit::Prefix(RouteId(0)));
    }
}
