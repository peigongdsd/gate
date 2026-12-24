import Spec.Transform
import Contract.SiteText

/-!
# Concrete `site.rs` UTF-8 Rewrite-Table Reader & Universal Round-Trip (Issue #42)

Reads the single-source-of-truth `ROUTE_REWRITES` table emitted by
`nix/render.nix` immediately after `PROVIDER_SCHEMAS` (and referenced directly
by `SITE` via `Action::proxy(ROUTE_REWRITES[h][r])`).

Reuses `Contract.Literal` (`number`, `quoted`, `decimal`, `literal`) and
`Contract.SiteText` (`eat`, `sepList`, `block`, `joinSep`, and the preceding
header table readers) — zero changes to `SiteText.lean` and zero custom lexer.
-/

namespace GateStudy.Contract.TransformText
open GateStudy.Spec GateStudy.Spec.Path GateStudy.Spec.Transform
open GateStudy.Contract.Literal GateStudy.Contract.SiteText

/-! ## 1. Compiled `ROUTE_REWRITES` AST & Resolution to `Spec.Transform` -/

inductive ProxyPathSpec where
  | preserve
  | strip (prefix_ : String)
  | rewrite (template : String)
  deriving DecidableEq, BEq, Repr

inductive ValueSpec where
  | literal (v : String)
  | credential (id : Nat)
  deriving DecidableEq, BEq, Repr

inductive HeaderValueSpec where
  | literal (v : String)
  | credential (id : Nat) (prefix_ : String)
  deriving DecidableEq, BEq, Repr

inductive SelectionSpec where
  | all
  | only (packed : String)
  | except (packed : String)
  deriving DecidableEq, BEq, Repr

structure QueryAssignSpec where
  key : String
  value : ValueSpec
  deriving DecidableEq, BEq, Repr

inductive QueryPlanSpec where
  | preserve
  | edit (selection : SelectionSpec) (set : List QueryAssignSpec) (assignedPacked : String)
  deriving DecidableEq, BEq, Repr

structure HeaderAssignSpec where
  name : String
  value : HeaderValueSpec
  deriving DecidableEq, BEq, Repr

structure HeaderPlanSpec where
  remove : List String
  set : List HeaderAssignSpec
  origin : Option String
  deriving DecidableEq, BEq, Repr

structure RewriteSpec where
  path : ProxyPathSpec
  query : QueryPlanSpec
  headers : HeaderPlanSpec
  deriving DecidableEq, BEq, Repr

structure ProxyRouteSpec where
  pool : Nat
  rewrite : RewriteSpec
  deriving DecidableEq, BEq, Repr

inductive VariableSpec where
  | clientIp | clientPort | peerIp | peerPort
  | requestMethod | requestScheme | requestHost | requestAuthority
  | requestPort | requestVersion | requestPath
  | hostName | hostPublicOrigin | listenerName
  deriving DecidableEq, BEq, Repr

inductive SegmentSpec where
  | literal (v : String)
  | var (v : VariableSpec)
  deriving DecidableEq, BEq, Repr

inductive SymbolicValueSpec where
  | literal (v : String)
  | credential (id : Nat)
  | template (segments : List SegmentSpec)
  deriving DecidableEq, BEq, Repr

inductive SymbolicHeaderValueSpec where
  | literal (v : String)
  | credential (id : Nat) (prefix_ : String)
  | template (segments : List SegmentSpec)
  deriving DecidableEq, BEq, Repr

structure SymbolicQueryAssignSpec where
  key : String
  value : SymbolicValueSpec
  deriving DecidableEq, BEq, Repr

inductive SymbolicQueryPlanSpec where
  | preserve
  | edit (selection : SelectionSpec) (set : List SymbolicQueryAssignSpec) (assignedPacked : String)
  deriving DecidableEq, BEq, Repr

structure SymbolicHeaderAssignSpec where
  name : String
  value : SymbolicHeaderValueSpec
  deriving DecidableEq, BEq, Repr

structure SymbolicHeaderPlanSpec where
  remove : List String
  set : List SymbolicHeaderAssignSpec
  origin : Option String
  deriving DecidableEq, BEq, Repr

structure SymbolicRewriteSpec where
  path : ProxyPathSpec
  query : SymbolicQueryPlanSpec
  headers : SymbolicHeaderPlanSpec
  deriving DecidableEq, BEq, Repr

structure SymbolicProxyRouteSpec where
  pool : Nat
  rewrite : SymbolicRewriteSpec
  deriving DecidableEq, BEq, Repr

abbrev RewriteTable := List (List (Option SymbolicProxyRouteSpec))

/-- Public request values supplied to resolve a symbolic row into the existing
    concrete row. The runtime adapter is trusted to supply values for exactly
    the variables the row declares. -/
abbrev PublicValues := VariableSpec → Option String

def resolveSegment (values : PublicValues) : SegmentSpec → Option String
  | .literal v => some v
  | .var v => values v

def resolveTemplate (values : PublicValues) (segments : List SegmentSpec) : Option String := do
  let parts ← segments.mapM (resolveSegment values)
  return String.join parts

def resolveSymbolicValue (values : PublicValues) : SymbolicValueSpec → Option ValueSpec
  | .literal v => some (.literal v)
  | .credential id => some (.credential id)
  | .template segments => do
    let v ← resolveTemplate values segments
    return .literal v

def resolveSymbolicHeaderValue (values : PublicValues) :
    SymbolicHeaderValueSpec → Option HeaderValueSpec
  | .literal v => some (.literal v)
  | .credential id pre => some (.credential id pre)
  | .template segments => do
    let v ← resolveTemplate values segments
    return .literal v

def resolveSymbolicQueryAssign (values : PublicValues) (a : SymbolicQueryAssignSpec) :
    Option QueryAssignSpec := do
  let v ← resolveSymbolicValue values a.value
  return ⟨a.key, v⟩

def resolveSymbolicQueryPlan (values : PublicValues) :
    SymbolicQueryPlanSpec → Option QueryPlanSpec
  | .preserve => some .preserve
  | .edit sel set packed => do
    let set' ← set.mapM (resolveSymbolicQueryAssign values)
    return .edit sel set' packed

def resolveSymbolicHeaderAssign (values : PublicValues) (a : SymbolicHeaderAssignSpec) :
    Option HeaderAssignSpec := do
  let v ← resolveSymbolicHeaderValue values a.value
  return ⟨a.name, v⟩

def resolveSymbolicHeaderPlan (values : PublicValues) :
    SymbolicHeaderPlanSpec → Option HeaderPlanSpec := fun h => do
  let set' ← h.set.mapM (resolveSymbolicHeaderAssign values)
  return ⟨h.remove, set', h.origin⟩

def resolveSymbolicRewrite (values : PublicValues) (r : SymbolicRewriteSpec) :
    Option RewriteSpec := do
  let q ← resolveSymbolicQueryPlan values r.query
  let h ← resolveSymbolicHeaderPlan values r.headers
  return ⟨r.path, q, h⟩

/-- Resolve references in a decoded `ROUTE_REWRITES` row to the existing
    concrete `ProxyRouteSpec`, keeping pool, path action, selection, assignment
    keys/order and credential IDs intact. -/
def resolveSymbolicProxyRoute (values : PublicValues) (s : SymbolicProxyRouteSpec) :
    Option ProxyRouteSpec := do
  let rw ← resolveSymbolicRewrite values s.rewrite
  return ⟨s.pool, rw⟩

def ProxyPathSpec.isEdited : ProxyPathSpec → Bool
  | .preserve => false
  | .strip _ | .rewrite _ => true

def SelectionSpec.toSelection : SelectionSpec → Spec.Transform.Selection
  | .all => .all
  | .only packed => .only (splitAmp (Path.bytes packed))
  | .except packed => .except (splitAmp (Path.bytes packed))

def resolveQueryAssign (resolveCred : Nat → Option Path.Bytes) (a : QueryAssignSpec) :
    Option (Path.Bytes × Path.Bytes) :=
  match a.value with
  | .literal v => some (Path.bytes a.key, Path.bytes v)
  | .credential id => do
    let v ← resolveCred id
    return (Path.bytes a.key, v)

def resolveQueryPlan (resolveCred : Nat → Option Path.Bytes) :
    QueryPlanSpec → Option Spec.Transform.QueryPlan
  | .preserve => some .preserve
  | .edit sel set _ => do
    let pairs ← set.mapM (resolveQueryAssign resolveCred)
    return .edit sel.toSelection pairs

def resolveHeaderAssign (resolveCred : Nat → Option Path.Bytes) (a : HeaderAssignSpec) :
    Option (Path.Bytes × Path.Bytes) :=
  match a.value with
  | .literal v => some (Path.bytes a.name, Path.bytes v)
  | .credential id pre => do
    let v ← resolveCred id
    return (Path.bytes a.name, Path.bytes pre ++ v)

def resolveHeaderPlan (resolveCred : Nat → Option Path.Bytes) (h : HeaderPlanSpec) :
    Option Spec.Transform.HeaderPlan := do
  let pairs ← h.set.mapM (resolveHeaderAssign resolveCred)
  return ⟨h.remove.map Path.bytes, pairs, h.origin.map Path.bytes⟩

def resolveRewrite (resolveCred : Nat → Option Path.Bytes) (r : RewriteSpec) :
    Option Spec.Transform.RewritePlan := do
  let q ← resolveQueryPlan resolveCred r.query
  let h ← resolveHeaderPlan resolveCred r.headers
  return ⟨r.path.isEdited, q, h⟩

/-! ## 2. Fixed-Format Readers Matching `nix/render.nix` -/

def readProxyPath : Reader ProxyPathSpec := fun xs =>
  match eat "ProxyPath::Preserve" xs with
  | some rest => some (.preserve, rest)
  | none =>
    match eat "ProxyPath::strip(" xs with
    | some ys => do
      let (pre, ')' :: rest) ← quoted ys | none
      return (.strip pre, rest)
    | none => do
      let ys ← eat "ProxyPath::Rewrite(" xs
      let (tmpl, ')' :: rest) ← quoted ys | none
      return (.rewrite tmpl, rest)

def readVariable : Reader VariableSpec := fun xs => do
  let ys ← eat "Variable::" xs
  match ys with
  | 'C'::'l'::'i'::'e'::'n'::'t'::'I'::'p'::rest => some (.clientIp, rest)
  | 'C'::'l'::'i'::'e'::'n'::'t'::'P'::'o'::'r'::'t'::rest => some (.clientPort, rest)
  | 'P'::'e'::'e'::'r'::'I'::'p'::rest => some (.peerIp, rest)
  | 'P'::'e'::'e'::'r'::'P'::'o'::'r'::'t'::rest => some (.peerPort, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'M'::'e'::'t'::'h'::'o'::'d'::rest => some (.requestMethod, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'S'::'c'::'h'::'e'::'m'::'e'::rest => some (.requestScheme, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'H'::'o'::'s'::'t'::rest => some (.requestHost, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'A'::'u'::'t'::'h'::'o'::'r'::'i'::'t'::'y'::rest => some (.requestAuthority, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'P'::'o'::'r'::'t'::rest => some (.requestPort, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'V'::'e'::'r'::'s'::'i'::'o'::'n'::rest => some (.requestVersion, rest)
  | 'R'::'e'::'q'::'u'::'e'::'s'::'t'::'P'::'a'::'t'::'h'::rest => some (.requestPath, rest)
  | 'H'::'o'::'s'::'t'::'N'::'a'::'m'::'e'::rest => some (.hostName, rest)
  | 'H'::'o'::'s'::'t'::'P'::'u'::'b'::'l'::'i'::'c'::'O'::'r'::'i'::'g'::'i'::'n'::rest => some (.hostPublicOrigin, rest)
  | 'L'::'i'::'s'::'t'::'e'::'n'::'e'::'r'::'N'::'a'::'m'::'e'::rest => some (.listenerName, rest)
  | _ => none

def readSegment : Reader SegmentSpec := fun xs =>
  match eat "Segment::Literal(" xs with
  | some ys => do
    let (v, ')' :: rest) ← quoted ys | none
    return (.literal v, rest)
  | none => do
    let ys ← eat "Segment::Variable(" xs
    let (v, ys) ← readVariable ys
    let rest ← eat ")" ys
    return (.var v, rest)

def readSegments : Reader (List SegmentSpec) := fun xs => do
  let ys ← eat "&[" xs
  sepList readSegment (ys.length + 1) ys

def readValue : Reader SymbolicValueSpec := fun xs =>
  match eat "Value::Literal(" xs with
  | some ys => do
    let (v, ')' :: rest) ← quoted ys | none
    return (.literal v, rest)
  | none =>
    match eat "Value::Credential(CredentialId(" xs with
    | some ys => do
      let (id, ')' :: ')' :: rest) ← number 10 ys | none
      return (.credential id, rest)
    | none => do
      let ys ← eat "Value::Template(" xs
      let (segments, ys) ← readSegments ys
      let rest ← eat ")" ys
      return (.template segments, rest)

def readHeaderValue : Reader SymbolicHeaderValueSpec := fun xs =>
  match eat "HeaderValueSpec::Literal(" xs with
  | some ys => do
    let (v, ')' :: rest) ← quoted ys | none
    return (.literal v, rest)
  | none =>
    match eat "HeaderValueSpec::Credential { id: CredentialId(" xs with
    | some ys => do
      let (id, ys) ← number 10 ys
      let ys ← eat "), prefix: " ys
      let (pre, ys) ← quoted ys
      let rest ← eat " }" ys
      return (.credential id pre, rest)
    | none => do
      let ys ← eat "HeaderValueSpec::Template(" xs
      let (segments, ys) ← readSegments ys
      let rest ← eat ")" ys
      return (.template segments, rest)

def readSelection : Reader SelectionSpec := fun xs =>
  match eat "Selection::All" xs with
  | some rest => some (.all, rest)
  | none =>
    match eat "Selection::Only(" xs with
    | some ys => do
      let (packed, ')' :: rest) ← quoted ys | none
      return (.only packed, rest)
    | none => do
      let ys ← eat "Selection::Except(" xs
      let (packed, ')' :: rest) ← quoted ys | none
      return (.except packed, rest)

def readQueryAssign : Reader SymbolicQueryAssignSpec := fun xs => do
  let ys ← eat "QueryAssignment { key: " xs
  let (k, ys) ← quoted ys
  let ys ← eat ", value: " ys
  let (v, ys) ← readValue ys
  let rest ← eat " }" ys
  return (⟨k, v⟩, rest)

def readQueryPlan : Reader SymbolicQueryPlanSpec := fun xs =>
  match eat "QueryPlan::Preserve" xs with
  | some rest => some (.preserve, rest)
  | none => do
    let ys ← eat "QueryPlan::Edit { selection: " xs
    let (sel, ys) ← readSelection ys
    let ys ← eat ", set: &[" ys
    let (set, ys) ← sepList readQueryAssign (ys.length + 1) ys
    let ys ← eat ", assigned_packed: " ys
    let (packed, ys) ← quoted ys
    let rest ← eat " }" ys
    return (.edit sel set packed, rest)

def readHeaderAssign : Reader SymbolicHeaderAssignSpec := fun xs => do
  let ys ← eat "HeaderAssignment { name: " xs
  let (n, ys) ← quoted ys
  let ys ← eat ", value: " ys
  let (v, ys) ← readHeaderValue ys
  let rest ← eat " }" ys
  return (⟨n, v⟩, rest)

def readOptString : Reader (Option String) := fun xs =>
  match eat "None" xs with
  | some rest => some (none, rest)
  | none => do
    let ys ← eat "Some(" xs
    let (s, ')' :: rest) ← quoted ys | none
    return (some s, rest)

def readHeaderPlan : Reader SymbolicHeaderPlanSpec := fun xs => do
  let ys ← eat "HeaderPlan { remove: &[" xs
  let (rem, ys) ← sepList quoted (ys.length + 1) ys
  let ys ← eat ", set: &[" ys
  let (set, ys) ← sepList readHeaderAssign (ys.length + 1) ys
  let ys ← eat ", origin: " ys
  let (orig, ys) ← readOptString ys
  let rest ← eat " }" ys
  return (⟨rem, set, orig⟩, rest)

def readRewrite : Reader SymbolicRewriteSpec := fun xs => do
  let ys ← eat "Rewrite { path: " xs
  let (p, ys) ← readProxyPath ys
  let ys ← eat ", query: " ys
  let (q, ys) ← readQueryPlan ys
  let ys ← eat ", headers: " ys
  let (h, ys) ← readHeaderPlan ys
  let rest ← eat " }" ys
  return (⟨p, q, h⟩, rest)

def readProxyRoute : Reader (Option SymbolicProxyRouteSpec) := fun xs =>
  match eat "None" xs with
  | some rest => some (none, rest)
  | none => do
    let ys ← eat "Some(ProxyRoutePlan { pool: PoolId(" xs
    let (pool, ys) ← number 10 ys
    let ys ← eat "), rewrite: " ys
    let (rw, ys) ← readRewrite ys
    let rest ← eat " })" ys
    return (some ⟨pool, rw⟩, rest)

def readHostRewrites : Reader (List (Option SymbolicProxyRouteSpec)) := fun xs => do
  let ys ← eat "&[" xs
  sepList readProxyRoute (ys.length + 1) ys

def rewritesHeader : String :=
  "#[allow(dead_code)]\n" ++
  "const ROUTE_REWRITES: &[&[Option<ProxyRoutePlan>]] = &["

/-- Reads `ROUTE_REWRITES` from a complete `site.rs` UTF-8 file immediately
    following `ROUTE_POLICIES`, `POLICY_PROVIDERS`, and `PROVIDER_SCHEMAS`. -/
def read (file : ByteArray) : Option RewriteTable := do
  let s ← String.fromUTF8? file
  let fuel := s.length + 1
  let xs ← eat fileHeader s.toList
  let (_, ys) ← block readHostRow fuel xs
  let ys ← eat policyHeader ys
  let (_, zs) ← block readPolicyProvider fuel ys
  let zs ← eat providerHeader zs
  let (_, ws) ← block readProvider fuel zs
  let ws ← eat rewritesHeader ws
  let (rewrites, _) ← block readHostRewrites fuel ws
  return rewrites

/-- Reads both `SiteText`'s decision tables and `ROUTE_REWRITES` from the same
    contiguous header prefix of `site.rs`. -/
def readBoth (file : ByteArray) : Option (Metadata.Tables Unit × RewriteTable) := do
  let s ← String.fromUTF8? file
  let fuel := s.length + 1
  let xs ← eat fileHeader s.toList
  let (hosts, ys) ← block readHostRow fuel xs
  let ys ← eat policyHeader ys
  let (policies, zs) ← block readPolicyProvider fuel ys
  let zs ← eat providerHeader zs
  let (providers, ws) ← block readProvider fuel zs
  let ws ← eat rewritesHeader ws
  let (rewrites, _) ← block readHostRewrites fuel ws
  return (⟨hosts, policies, providers⟩, rewrites)

/-! ## 3. Canonical Printer & Universal Round-Trip Proof -/

def fmtProxyPath : ProxyPathSpec → String
  | .preserve => "ProxyPath::Preserve"
  | .strip pre => "ProxyPath::strip(" ++ Native.quote pre ++ ")"
  | .rewrite tmpl => "ProxyPath::Rewrite(" ++ Native.quote tmpl ++ ")"

def fmtVariable : VariableSpec → String
  | .clientIp => "Variable::ClientIp"
  | .clientPort => "Variable::ClientPort"
  | .peerIp => "Variable::PeerIp"
  | .peerPort => "Variable::PeerPort"
  | .requestMethod => "Variable::RequestMethod"
  | .requestScheme => "Variable::RequestScheme"
  | .requestHost => "Variable::RequestHost"
  | .requestAuthority => "Variable::RequestAuthority"
  | .requestPort => "Variable::RequestPort"
  | .requestVersion => "Variable::RequestVersion"
  | .requestPath => "Variable::RequestPath"
  | .hostName => "Variable::HostName"
  | .hostPublicOrigin => "Variable::HostPublicOrigin"
  | .listenerName => "Variable::ListenerName"

def fmtSegment : SegmentSpec → String
  | .literal v => "Segment::Literal(" ++ Native.quote v ++ ")"
  | .var v => "Segment::Variable(" ++ fmtVariable v ++ ")"

def fmtSegments (segments : List SegmentSpec) : String :=
  "&[" ++ joinSep ", " (segments.map fmtSegment) ++ "]"

def fmtValue : SymbolicValueSpec → String
  | .literal v => "Value::Literal(" ++ Native.quote v ++ ")"
  | .credential id => "Value::Credential(CredentialId(" ++ toString id ++ "))"
  | .template segments => "Value::Template(" ++ fmtSegments segments ++ ")"

def fmtHeaderValue : SymbolicHeaderValueSpec → String
  | .literal v => "HeaderValueSpec::Literal(" ++ Native.quote v ++ ")"
  | .credential id pre =>
    "HeaderValueSpec::Credential { id: CredentialId(" ++ toString id ++
    "), prefix: " ++ Native.quote pre ++ " }"
  | .template segments => "HeaderValueSpec::Template(" ++ fmtSegments segments ++ ")"

def fmtSelection : SelectionSpec → String
  | .all => "Selection::All"
  | .only p => "Selection::Only(" ++ Native.quote p ++ ")"
  | .except p => "Selection::Except(" ++ Native.quote p ++ ")"

def fmtQueryAssign (a : SymbolicQueryAssignSpec) : String :=
  "QueryAssignment { key: " ++ Native.quote a.key ++
  ", value: " ++ fmtValue a.value ++ " }"

def fmtQueryPlan : SymbolicQueryPlanSpec → String
  | .preserve => "QueryPlan::Preserve"
  | .edit sel set packed =>
    "QueryPlan::Edit { selection: " ++ fmtSelection sel ++
    ", set: &[" ++ joinSep ", " (set.map fmtQueryAssign) ++
    "], assigned_packed: " ++ Native.quote packed ++ " }"

def fmtHeaderAssign (a : SymbolicHeaderAssignSpec) : String :=
  "HeaderAssignment { name: " ++ Native.quote a.name ++
  ", value: " ++ fmtHeaderValue a.value ++ " }"

def fmtOptString : Option String → String
  | none => "None"
  | some s => "Some(" ++ Native.quote s ++ ")"

def fmtHeaderPlan (h : SymbolicHeaderPlanSpec) : String :=
  "HeaderPlan { remove: &[" ++ joinSep ", " (h.remove.map Native.quote) ++
  "], set: &[" ++ joinSep ", " (h.set.map fmtHeaderAssign) ++
  "], origin: " ++ fmtOptString h.origin ++ " }"

def fmtRewrite (r : SymbolicRewriteSpec) : String :=
  "Rewrite { path: " ++ fmtProxyPath r.path ++
  ", query: " ++ fmtQueryPlan r.query ++
  ", headers: " ++ fmtHeaderPlan r.headers ++ " }"

def fmtProxyRoute : Option SymbolicProxyRouteSpec → String
  | none => "None"
  | some p =>
    "Some(ProxyRoutePlan { pool: PoolId(" ++ toString p.pool ++
    "), rewrite: " ++ fmtRewrite p.rewrite ++ " })"

def fmtHostRewrites (row : List (Option SymbolicProxyRouteSpec)) : String :=
  "&[" ++ joinSep ", " (row.map fmtProxyRoute) ++ "]"

def renderRewritesBlock (r : RewriteTable) : String :=
  rewritesHeader ++ fmtBlock fmtHostRewrites r

def renderHeader (t : Metadata.Tables Unit) (r : RewriteTable) : String :=
  renderTables t ++ renderRewritesBlock r

/-! ## 4. Round-Trip Helpers & Theorems -/

private theorem sepList_ok {α : Type} (item : Reader α) (fmt : α → String)
    (hitem : ∀ a rest, item ((fmt a).toList ++ rest) = some (a, rest))
    (hne : ∀ a, ∃ c cs, (fmt a).toList = c :: cs ∧ c ≠ ']')
    (xs : List α) (rest : List Char) (fuel : Nat) (hfuel : xs.length < fuel) :
    sepList item fuel ((joinSep ", " (xs.map fmt)).toList ++ ']' :: rest) = some (xs, rest) := by
  induction xs generalizing fuel with
  | nil =>
    cases fuel with
    | zero => omega
    | succ k => rfl
  | cons a as ih =>
    cases fuel with
    | zero => omega
    | succ k =>
      obtain ⟨c, cs, hfmt, hne_c⟩ := hne a
      cases as with
      | nil =>
        simp only [List.map_cons, List.map_nil, joinSep]
        have hhd : ((fmt a).toList ++ ']' :: rest).head? ≠ some ']' := by
          rw [hfmt]; simpa using hne_c
        rw [sepList, ite_eq_right hhd, hitem a (']' :: rest)]
        rfl
      | cons b bs =>
        simp only [List.map_cons, joinSep, String.toList_append, List.append_assoc]
        have hsp : ", ".toList = [',', ' '] := rfl
        rw [hsp]
        simp only [List.cons_append, List.nil_append]
        let tail := ',' :: ' ' :: ((joinSep ", " (fmt b :: bs.map fmt)).toList ++ ']' :: rest)
        have hhd : ((fmt a).toList ++ tail).head? ≠ some ']' := by
          rw [hfmt]; simpa using hne_c
        have hstep := hitem a tail
        have hrec := ih k (by simpa using hfuel)
        simp only [List.map_cons] at hrec
        rw [sepList, ite_eq_right hhd]
        change (do
          let (a', tail') ← item ((fmt a).toList ++ tail)
          match tail' with
          | ',' :: ' ' :: more =>
            let (as', rest') ← sepList item k more
            some (a' :: as', rest')
          | ']' :: rest' => some ([a'], rest')
          | _ => none) = _
        rw [hstep]
        simp only [Option.bind_eq_bind, Option.bind_some, tail, hrec]

private theorem lines_ok {α : Type} (item : Reader α) (fmt : α → String)
    (hitem : ∀ a rest, item ((fmt a).toList ++ rest) = some (a, rest))
    (hne : ∀ a, ∃ c cs, (fmt a).toList = c :: cs ∧ c ≠ ']')
    (xs : List α) (rest : List Char) (fuel : Nat) (hfuel : xs.length < fuel) :
    lines item fuel ((String.join (xs.map fun a => fmt a ++ ",\n")).toList ++ "];\n".toList ++ rest) =
      some (xs, rest) := by
  induction xs generalizing fuel with
  | nil =>
    cases fuel with
    | zero => omega
    | succ k =>
      have hempty : (String.join ([] : List String)).toList = [] := rfl
      simp only [List.map_nil, hempty, List.nil_append]
      rw [lines]
      have hhd : ("];\n".toList ++ rest).head? = some ']' := rfl
      rw [ite_eq_left hhd, eat_ok]
  | cons a as ih =>
    cases fuel with
    | zero => omega
    | succ k =>
      obtain ⟨c, cs, hfmt, hne_c⟩ := hne a
      have hjoin : String.join ((a :: as).map fun x => fmt x ++ ",\n") =
          fmt a ++ ",\n" ++ String.join (as.map fun x => fmt x ++ ",\n") :=
        String.join_append (l := [fmt a ++ ",\n"]) (m := as.map fun x => fmt x ++ ",\n")
      have hnl : ",\n".toList = [',', '\n'] := rfl
      simp only [hjoin, String.toList_append, List.append_assoc, hnl, List.cons_append, List.nil_append]
      let after := (String.join (as.map fun x => fmt x ++ ",\n")).toList ++ ("];\n".toList ++ rest)
      have hhd : ((fmt a).toList ++ ',' :: '\n' :: after).head? ≠ some ']' := by
        rw [hfmt]; simpa using hne_c
      have hstep := hitem a (',' :: '\n' :: after)
      have hrec := ih k (by simpa using hfuel)
      rw [lines, ite_eq_right hhd]
      change (do
        let (a', ',' :: '\n' :: tail') ← item ((fmt a).toList ++ ',' :: '\n' :: after) | none
        let (as', rest') ← lines item k tail'
        some (a' :: as', rest')) = _
      rw [hstep]
      simp only [Option.bind_eq_bind, Option.bind_some, after]
      rw [← List.append_assoc, hrec]
      rfl

private theorem block_ok {α : Type} (item : Reader α) (fmt : α → String)
    (hitem : ∀ a rest, item ((fmt a).toList ++ rest) = some (a, rest))
    (hne : ∀ a, ∃ c cs, (fmt a).toList = c :: cs ∧ c ≠ ']')
    (xs : List α) (rest : List Char) (fuel : Nat) (hfuel : xs.length < fuel) :
    block item fuel ((fmtBlock fmt xs).toList ++ rest) = some (xs, rest) := by
  cases xs with
  | nil =>
    simp only [fmtBlock, List.isEmpty_nil, ↓reduceIte, block, eat_ok]
  | cons a as =>
    simp only [fmtBlock, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, block,
      String.toList_append, List.append_assoc]
    have hnl : "\n".toList = ['\n'] := rfl
    rw [hnl, List.cons_append, List.nil_append]
    have hno : eat "];\n" ('\n' :: ((String.join ((a :: as).map fun x => fmt x ++ ",\n")).toList ++
        ("];\n".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, ← List.append_assoc]
    exact lines_ok item fmt hitem hne (a :: as) rest fuel hfuel

private theorem joinSep_len_ge {α : Type} (f : α → String) (hpos : ∀ a, 0 < (f a).length)
    (xs : List α) : xs.length ≤ (joinSep ", " (xs.map f)).length := by
  induction xs with
  | nil => simp [joinSep]
  | cons a as ih =>
    cases as with
    | nil =>
      have := hpos a
      simp [joinSep]; omega
    | cons b bs =>
      have ha := hpos a
      simp only [List.map_cons, List.length_cons, joinSep, String.length_append] at ih ⊢
      have hsep : (", ").length = 2 := rfl
      omega

private theorem join_lines_len_ge {α : Type} (f : α → String) (xs : List α) :
    xs.length ≤ (String.join (xs.map fun a => f a ++ ",\n")).length := by
  induction xs with
  | nil => simp
  | cons a as ih =>
    have hjoin : String.join ((a :: as).map fun x => f x ++ ",\n") =
        f a ++ ",\n" ++ String.join (as.map fun x => f x ++ ",\n") :=
      String.join_append (l := [f a ++ ",\n"]) (m := as.map fun x => f x ++ ",\n")
    rw [hjoin, String.length_append, String.length_append, List.length_cons]
    have hnl : (",\n").length = 2 := rfl
    omega

private theorem fmtBlock_len_ge {α : Type} (f : α → String) (xs : List α) :
    xs.length ≤ (fmtBlock f xs).length := by
  cases xs with
  | nil => simp [fmtBlock]
  | cons a as =>
    have := join_lines_len_ge f (a :: as)
    simp only [fmtBlock, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte, String.length_append]
    omega

private theorem quote_head (s : String) : ∃ cs, (Native.quote s).toList = '"' :: cs := by
  have hlit := Contract.Literal.literal s []
  cases h : (Native.quote s).toList with
  | nil => rw [h] at hlit; simp [quoted] at hlit
  | cons c cs =>
    rw [h] at hlit
    cases hc : c == '"' with
    | true =>
      have : c = '"' := by simpa using hc
      subst this; exact ⟨cs, rfl⟩
    | false =>
      have hne : c ≠ '"' := by intro e; subst e; simp at hc
      unfold quoted at hlit
      cases c with
      | mk val valid =>
        split at hlit
        · rename_i xs heq; cases heq; exact absurd rfl hne
        · simp at hlit

private theorem quote_ne_rbracket (s : String) :
    ∃ c cs, (Native.quote s).toList = c :: cs ∧ c ≠ ']' := by
  obtain ⟨cs, h⟩ := quote_head s
  exact ⟨'"', cs, h, by decide⟩

private theorem quote_pos (s : String) : 0 < (Native.quote s).length := by
  obtain ⟨cs, h⟩ := quote_head s
  have := congrArg List.length h
  rw [String.length_toList] at this
  simp at this
  omega

private theorem proxyPath_ok (p : ProxyPathSpec) (rest : List Char) :
    readProxyPath ((fmtProxyPath p).toList ++ rest) = some (p, rest) := by
  cases p with
  | preserve => rw [fmtProxyPath, readProxyPath, eat_ok]
  | strip pre =>
    rw [fmtProxyPath, readProxyPath]
    simp only [String.toList_append, List.append_assoc]
    have hno1 : eat "ProxyPath::Preserve"
        ("ProxyPath::strip(".toList ++ ((Native.quote pre).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno1, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.literal pre (')' :: rest)]
    rfl
  | rewrite tmpl =>
    rw [fmtProxyPath, readProxyPath]
    simp only [String.toList_append, List.append_assoc]
    have hno1 : eat "ProxyPath::Preserve"
        ("ProxyPath::Rewrite(".toList ++ ((Native.quote tmpl).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    have hno2 : eat "ProxyPath::strip("
        ("ProxyPath::Rewrite(".toList ++ ((Native.quote tmpl).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno1, hno2, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [Contract.Literal.literal tmpl (')' :: rest)]
    rfl

private theorem variable_ok (v : VariableSpec) (rest : List Char) :
    readVariable ((fmtVariable v).toList ++ rest) = some (v, rest) := by
  cases v <;> rfl

private theorem segment_pos (s : SegmentSpec) : 0 < (fmtSegment s).length := by
  cases s with
  | literal v =>
    have h : 0 < ("Segment::Literal(").length := by decide
    simp only [fmtSegment, String.length_append]
    omega
  | var v =>
    have h : 0 < ("Segment::Variable(").length := by decide
    simp only [fmtSegment, fmtVariable, String.length_append]
    omega

private theorem segment_ne (s : SegmentSpec) :
    ∃ c cs, (fmtSegment s).toList = c :: cs ∧ c ≠ ']' := by
  cases s with
  | literal v =>
    exact ⟨'S', "egment::Literal(".toList ++ ((Native.quote v).toList ++ ")".toList),
      by simp [fmtSegment, String.toList_append], by decide⟩
  | var v =>
    exact ⟨'S', "egment::Variable(".toList ++ ((fmtVariable v).toList ++ ")".toList),
      by simp [fmtSegment, String.toList_append], by decide⟩

private theorem segment_ok (s : SegmentSpec) (rest : List Char) :
    readSegment ((fmtSegment s).toList ++ rest) = some (s, rest) := by
  cases s with
  | literal v =>
    rw [fmtSegment, readSegment]
    simp only [String.toList_append, List.append_assoc, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.literal v (')' :: rest)]
    rfl
  | var v =>
    rw [fmtSegment, readSegment]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "Segment::Literal("
        ("Segment::Variable(".toList ++ ((fmtVariable v).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [variable_ok v (")".toList ++ rest)]
    simp only [Option.bind_some, eat_ok]
    rfl

private theorem segments_ok (segments : List SegmentSpec) (rest : List Char) :
    readSegments ((fmtSegments segments).toList ++ rest) = some (segments, rest) := by
  rw [fmtSegments, readSegments]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  have hbr : "]".toList = [']'] := rfl
  rw [hbr, List.cons_append, List.nil_append]
  have hlen : segments.length <
      ((joinSep ", " (segments.map fmtSegment)).toList ++ ']' :: rest).length + 1 := by
    have hge := joinSep_len_ge fmtSegment segment_pos segments
    simp only [List.length_append, String.length_toList]
    omega
  exact sepList_ok readSegment fmtSegment segment_ok segment_ne segments rest _ hlen

private theorem value_ok (v : SymbolicValueSpec) (rest : List Char) :
    readValue ((fmtValue v).toList ++ rest) = some (v, rest) := by
  cases v with
  | literal s =>
    rw [fmtValue, readValue]
    simp only [String.toList_append, List.append_assoc, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.literal s (')' :: rest)]
    rfl
  | credential id =>
    rw [fmtValue, readValue]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "Value::Literal("
        ("Value::Credential(CredentialId(".toList ++ ((toString id).toList ++ ("))".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hclose : "))".toList = [')', ')'] := rfl
    rw [hclose, List.cons_append, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.decimal id ')' (')' :: rest) (by decide)]
    rfl
  | template segments =>
    rw [fmtValue, readValue]
    simp only [String.toList_append, List.append_assoc]
    have hno1 : eat "Value::Literal("
        ("Value::Template(".toList ++ ((fmtSegments segments).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    have hno2 : eat "Value::Credential(CredentialId("
        ("Value::Template(".toList ++ ((fmtSegments segments).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno1, hno2, eat_ok]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [segments_ok segments (")".toList ++ rest)]
    simp only [Option.bind_some, eat_ok]
    rfl

private theorem headerValue_ok (v : SymbolicHeaderValueSpec) (rest : List Char) :
    readHeaderValue ((fmtHeaderValue v).toList ++ rest) = some (v, rest) := by
  cases v with
  | literal s =>
    rw [fmtHeaderValue, readHeaderValue]
    simp only [String.toList_append, List.append_assoc, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.literal s (')' :: rest)]
    rfl
  | credential id pre =>
    rw [fmtHeaderValue, readHeaderValue]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "HeaderValueSpec::Literal("
        ("HeaderValueSpec::Credential { id: CredentialId(".toList ++
          ((toString id).toList ++ ("), prefix: ".toList ++ ((Native.quote pre).toList ++ (" }".toList ++ rest))))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hmid : "), prefix: ".toList = ')' :: ", prefix: ".toList := rfl
    simp only [Option.bind_eq_bind]
    rw [hmid, List.cons_append]
    rw [Contract.Literal.decimal id ')' (", prefix: ".toList ++ ((Native.quote pre).toList ++ (" }".toList ++ rest))) (by decide)]
    simp only [Option.bind_some]
    rw [← List.cons_append, ← hmid, eat_ok, Option.bind_some]
    rw [Contract.Literal.literal pre (" }".toList ++ rest), Option.bind_some, eat_ok]
    rfl
  | template segments =>
    rw [fmtHeaderValue, readHeaderValue]
    simp only [String.toList_append, List.append_assoc]
    have hno1 : eat "HeaderValueSpec::Literal("
        ("HeaderValueSpec::Template(".toList ++ ((fmtSegments segments).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    have hno2 : eat "HeaderValueSpec::Credential { id: CredentialId("
        ("HeaderValueSpec::Template(".toList ++ ((fmtSegments segments).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno1, hno2, eat_ok]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [segments_ok segments (")".toList ++ rest)]
    simp only [Option.bind_some, eat_ok]
    rfl

private theorem selection_ok (sel : SelectionSpec) (rest : List Char) :
    readSelection ((fmtSelection sel).toList ++ rest) = some (sel, rest) := by
  cases sel with
  | all => rw [fmtSelection, readSelection, eat_ok]
  | only p =>
    rw [fmtSelection, readSelection]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "Selection::All"
        ("Selection::Only(".toList ++ ((Native.quote p).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind]
    rw [Contract.Literal.literal p (')' :: rest)]
    rfl
  | except p =>
    rw [fmtSelection, readSelection]
    simp only [String.toList_append, List.append_assoc]
    have hno1 : eat "Selection::All"
        ("Selection::Except(".toList ++ ((Native.quote p).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    have hno2 : eat "Selection::Only("
        ("Selection::Except(".toList ++ ((Native.quote p).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno1, hno2, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [Contract.Literal.literal p (')' :: rest)]
    rfl

private theorem queryAssign_ok (a : SymbolicQueryAssignSpec) (rest : List Char) :
    readQueryAssign ((fmtQueryAssign a).toList ++ rest) = some (a, rest) := by
  rcases a with ⟨k, v⟩
  rw [fmtQueryAssign, readQueryAssign]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  rw [Contract.Literal.literal k (", value: ".toList ++ ((fmtValue v).toList ++ (" }".toList ++ rest)))]
  simp only [Option.bind_some, eat_ok]
  rw [value_ok v (" }".toList ++ rest)]
  simp only [Option.bind_some, eat_ok]
  rfl

private theorem queryAssign_ne (a : SymbolicQueryAssignSpec) :
    ∃ c cs, (fmtQueryAssign a).toList = c :: cs ∧ c ≠ ']' :=
  ⟨'Q', "ueryAssignment { key: ".toList ++ (Native.quote a.key).toList ++
    ", value: ".toList ++ (fmtValue a.value).toList ++ " }".toList,
    by simp only [fmtQueryAssign, String.toList_append, List.append_assoc]; rfl, by decide⟩

private theorem queryAssign_pos (a : SymbolicQueryAssignSpec) : 0 < (fmtQueryAssign a).length := by
  simp only [fmtQueryAssign, String.length_append]
  have : ("QueryAssignment { key: ").length = 23 := rfl
  omega

private theorem queryPlan_ok (q : SymbolicQueryPlanSpec) (rest : List Char) :
    readQueryPlan ((fmtQueryPlan q).toList ++ rest) = some (q, rest) := by
  cases q with
  | preserve => rw [fmtQueryPlan, readQueryPlan, eat_ok]
  | edit sel set packed =>
    rw [fmtQueryPlan, readQueryPlan]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "QueryPlan::Preserve"
        ("QueryPlan::Edit { selection: ".toList ++ ((fmtSelection sel).toList ++
          (", set: &[".toList ++ ((joinSep ", " (set.map fmtQueryAssign)).toList ++
            ("], assigned_packed: ".toList ++ ((Native.quote packed).toList ++ (" }".toList ++ rest))))))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [selection_ok sel (", set: &[".toList ++ ((joinSep ", " (set.map fmtQueryAssign)).toList ++
      ("], assigned_packed: ".toList ++ ((Native.quote packed).toList ++ (" }".toList ++ rest)))))]
    simp only [Option.bind_some, eat_ok]
    have hbr : "], assigned_packed: ".toList = ']' :: ", assigned_packed: ".toList := rfl
    rw [hbr, List.cons_append]
    have hlen : set.length <
        ((joinSep ", " (set.map fmtQueryAssign)).toList ++ ']' ::
          (", assigned_packed: ".toList ++ ((Native.quote packed).toList ++ (" }".toList ++ rest)))).length + 1 := by
      have hge := joinSep_len_ge fmtQueryAssign queryAssign_pos set
      simp only [List.length_append, String.length_toList]
      omega
    rw [sepList_ok readQueryAssign fmtQueryAssign queryAssign_ok queryAssign_ne set _ _ hlen]
    simp only [Option.bind_some, eat_ok]
    rw [Contract.Literal.literal packed (" }".toList ++ rest)]
    simp only [Option.bind_some, eat_ok]
    rfl

private theorem headerAssign_ok (a : SymbolicHeaderAssignSpec) (rest : List Char) :
    readHeaderAssign ((fmtHeaderAssign a).toList ++ rest) = some (a, rest) := by
  rcases a with ⟨n, v⟩
  rw [fmtHeaderAssign, readHeaderAssign]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  rw [Contract.Literal.literal n (", value: ".toList ++ ((fmtHeaderValue v).toList ++ (" }".toList ++ rest)))]
  simp only [Option.bind_some, eat_ok]
  rw [headerValue_ok v (" }".toList ++ rest)]
  simp only [Option.bind_some, eat_ok]
  rfl

private theorem headerAssign_ne (a : SymbolicHeaderAssignSpec) :
    ∃ c cs, (fmtHeaderAssign a).toList = c :: cs ∧ c ≠ ']' :=
  ⟨'H', "eaderAssignment { name: ".toList ++ (Native.quote a.name).toList ++
    ", value: ".toList ++ (fmtHeaderValue a.value).toList ++ " }".toList,
    by simp only [fmtHeaderAssign, String.toList_append, List.append_assoc]; rfl, by decide⟩

private theorem headerAssign_pos (a : SymbolicHeaderAssignSpec) : 0 < (fmtHeaderAssign a).length := by
  simp only [fmtHeaderAssign, String.length_append]
  have : ("HeaderAssignment { name: ").length = 25 := rfl
  omega

private theorem optString_ok (o : Option String) (rest : List Char) :
    readOptString ((fmtOptString o).toList ++ rest) = some (o, rest) := by
  cases o with
  | none => rw [fmtOptString, readOptString, eat_ok]
  | some s =>
    rw [fmtOptString, readOptString]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "None" ("Some(".toList ++ ((Native.quote s).toList ++ (")".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hclose : ")".toList = [')'] := rfl
    rw [hclose, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [Contract.Literal.literal s (')' :: rest)]
    rfl

private theorem headerPlan_ok (h : SymbolicHeaderPlanSpec) (rest : List Char) :
    readHeaderPlan ((fmtHeaderPlan h).toList ++ rest) = some (h, rest) := by
  rcases h with ⟨rem, set, orig⟩
  rw [fmtHeaderPlan, readHeaderPlan]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  have hbr1 : "], set: &[".toList = ']' :: ", set: &[".toList := rfl
  have hbr2 : "], origin: ".toList = ']' :: ", origin: ".toList := rfl
  rw [hbr1, List.cons_append]
  have hlen1 : rem.length <
      ((joinSep ", " (rem.map Native.quote)).toList ++ ']' ::
        (", set: &[".toList ++ ((joinSep ", " (set.map fmtHeaderAssign)).toList ++
          ("], origin: ".toList ++ ((fmtOptString orig).toList ++ (" }".toList ++ rest)))))).length + 1 := by
    have hge := joinSep_len_ge Native.quote quote_pos rem
    simp only [List.length_append, String.length_toList]
    omega
  rw [sepList_ok quoted Native.quote Contract.Literal.literal quote_ne_rbracket rem _ _ hlen1]
  simp only [Option.bind_some, eat_ok]
  rw [hbr2, List.cons_append]
  have hlen2 : set.length <
      ((joinSep ", " (set.map fmtHeaderAssign)).toList ++ ']' ::
        (", origin: ".toList ++ ((fmtOptString orig).toList ++ (" }".toList ++ rest)))).length + 1 := by
    have hge := joinSep_len_ge fmtHeaderAssign headerAssign_pos set
    simp only [List.length_append, String.length_toList]
    omega
  rw [sepList_ok readHeaderAssign fmtHeaderAssign headerAssign_ok headerAssign_ne set _ _ hlen2]
  simp only [Option.bind_some, eat_ok]
  rw [optString_ok orig (" }".toList ++ rest)]
  simp only [Option.bind_some, eat_ok]
  rfl

private theorem rewrite_ok (r : SymbolicRewriteSpec) (rest : List Char) :
    readRewrite ((fmtRewrite r).toList ++ rest) = some (r, rest) := by
  rcases r with ⟨p, q, h⟩
  rw [fmtRewrite, readRewrite]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  rw [proxyPath_ok p (", query: ".toList ++ ((fmtQueryPlan q).toList ++
    (", headers: ".toList ++ ((fmtHeaderPlan h).toList ++ (" }".toList ++ rest)))))]
  simp only [Option.bind_some, eat_ok]
  rw [queryPlan_ok q (", headers: ".toList ++ ((fmtHeaderPlan h).toList ++ (" }".toList ++ rest)))]
  simp only [Option.bind_some, eat_ok]
  rw [headerPlan_ok h (" }".toList ++ rest)]
  simp only [Option.bind_some, eat_ok]
  rfl

private theorem proxyRoute_ok (o : Option SymbolicProxyRouteSpec) (rest : List Char) :
    readProxyRoute ((fmtProxyRoute o).toList ++ rest) = some (o, rest) := by
  cases o with
  | none => rw [fmtProxyRoute, readProxyRoute, eat_ok]
  | some p =>
    rcases p with ⟨pool, rwSpec⟩
    rw [fmtProxyRoute, readProxyRoute]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "None"
        ("Some(ProxyRoutePlan { pool: PoolId(".toList ++ ((toString pool).toList ++
          ("), rewrite: ".toList ++ ((fmtRewrite rwSpec).toList ++ (" })".toList ++ rest))))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    simp only [Option.bind_eq_bind, Option.bind_some]
    have hmid : "), rewrite: ".toList = ')' :: ", rewrite: ".toList := rfl
    rw [hmid, List.cons_append]
    rw [Contract.Literal.decimal pool ')' (", rewrite: ".toList ++ ((fmtRewrite rwSpec).toList ++ (" })".toList ++ rest))) (by decide)]
    simp only [Option.bind_some]
    rw [← List.cons_append, ← hmid, eat_ok, Option.bind_some]
    rw [rewrite_ok rwSpec (" })".toList ++ rest)]
    simp only [Option.bind_some, eat_ok]
    rfl

private theorem proxyRoute_ne (o : Option SymbolicProxyRouteSpec) :
    ∃ c cs, (fmtProxyRoute o).toList = c :: cs ∧ c ≠ ']' := by
  cases o with
  | none => exact ⟨'N', "one".toList, rfl, by decide⟩
  | some p =>
    exact ⟨'S', "ome(ProxyRoutePlan { pool: PoolId(".toList ++ (toString p.pool).toList ++
      "), rewrite: ".toList ++ (fmtRewrite p.rewrite).toList ++ " })".toList,
      by simp only [fmtProxyRoute, String.toList_append, List.append_assoc]; rfl, by decide⟩

private theorem proxyRoute_pos (o : Option SymbolicProxyRouteSpec) : 0 < (fmtProxyRoute o).length := by
  cases o with
  | none => decide
  | some p =>
    simp only [fmtProxyRoute, String.length_append]
    have : ("Some(ProxyRoutePlan { pool: PoolId(").length = 35 := rfl
    omega

private theorem hostRewrites_ok (row : List (Option SymbolicProxyRouteSpec)) (rest : List Char) :
    readHostRewrites ((fmtHostRewrites row).toList ++ rest) = some (row, rest) := by
  rw [fmtHostRewrites, readHostRewrites]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  have hbr : "]".toList = [']'] := rfl
  rw [hbr, List.cons_append, List.nil_append]
  have hlen : row.length < ((joinSep ", " (row.map fmtProxyRoute)).toList ++ ']' :: rest).length + 1 := by
    have hge := joinSep_len_ge fmtProxyRoute proxyRoute_pos row
    simp only [List.length_append, String.length_toList]
    omega
  exact sepList_ok readProxyRoute fmtProxyRoute proxyRoute_ok proxyRoute_ne row rest _ hlen

private theorem routePolicy_ok (p : Option Nat × Unit) (rest : List Char) :
    readRoutePolicy ((fmtRoutePolicy p).toList ++ rest) = some (p, rest) := by
  rcases p with ⟨pol, ⟨⟩⟩
  cases pol with
  | none => rw [fmtRoutePolicy, readRoutePolicy, eat_ok]
  | some k =>
    rw [fmtRoutePolicy, readRoutePolicy]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "None" ("Some(PolicyId(".toList ++ ((toString k).toList ++ ("))".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hclose : "))".toList = [')', ')'] := rfl
    rw [hclose, List.cons_append, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [Contract.Literal.decimal k ')' (')' :: rest) (by decide)]
    rfl

private theorem routePolicy_ne (p : Option Nat × Unit) :
    ∃ c cs, (fmtRoutePolicy p).toList = c :: cs ∧ c ≠ ']' := by
  rcases p with ⟨pol, ⟨⟩⟩
  cases pol with
  | none => exact ⟨'N', "one".toList, rfl, by decide⟩
  | some k =>
    exact ⟨'S', "ome(PolicyId(".toList ++ (toString k).toList ++ "))".toList,
      by simp only [fmtRoutePolicy, String.toList_append, List.append_assoc]; rfl, by decide⟩

private theorem routePolicy_pos (p : Option Nat × Unit) : 0 < (fmtRoutePolicy p).length := by
  rcases p with ⟨pol, ⟨⟩⟩
  cases pol with
  | none => decide
  | some k =>
    simp only [fmtRoutePolicy, String.length_append]
    have : ("Some(PolicyId(").length = 14 := rfl
    omega

private theorem hostRow_ok (rows : List (Option Nat × Unit)) (rest : List Char) :
    readHostRow ((fmtHostRow rows).toList ++ rest) = some (rows, rest) := by
  rw [fmtHostRow, readHostRow]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  have hbr : "]".toList = [']'] := rfl
  rw [hbr, List.cons_append, List.nil_append]
  have hlen : rows.length < ((joinSep ", " (rows.map fmtRoutePolicy)).toList ++ ']' :: rest).length + 1 := by
    have hge := joinSep_len_ge fmtRoutePolicy routePolicy_pos rows
    simp only [List.length_append, String.length_toList]
    omega
  exact sepList_ok readRoutePolicy fmtRoutePolicy routePolicy_ok routePolicy_ne rows rest _ hlen

private theorem policyProvider_ok (p : Option Nat) (rest : List Char) :
    readPolicyProvider ((fmtPolicyProvider p).toList ++ rest) = some (p, rest) := by
  cases p with
  | none => rw [fmtPolicyProvider, readPolicyProvider, eat_ok]
  | some j =>
    rw [fmtPolicyProvider, readPolicyProvider]
    simp only [String.toList_append, List.append_assoc]
    have hno : eat "None" ("Some(ProviderId(".toList ++ ((toString j).toList ++ ("))".toList ++ rest))) = none := by
      unfold eat; simp
    rw [hno, eat_ok]
    have hclose : "))".toList = [')', ')'] := rfl
    rw [hclose, List.cons_append, List.cons_append, List.nil_append]
    simp only [Option.bind_eq_bind, Option.bind_some]
    rw [Contract.Literal.decimal j ')' (')' :: rest) (by decide)]
    rfl

private theorem claimSource_ok (s : Spec.IAP.Source) (rest : List Char) :
    readClaimSource ((fmtClaimSource s).toList ++ rest) = some (s, rest) := by
  cases s with
  | idToken => rw [fmtClaimSource, readClaimSource, eat_ok]
  | userInfo =>
    rw [fmtClaimSource, readClaimSource]
    have hno : eat "ClaimSource::IdToken" ("ClaimSource::UserInfo".toList ++ rest) = none := by
      unfold eat; simp
    rw [hno, eat_ok]; rfl

private theorem claim_ok (c : Spec.IAP.Claim) (rest : List Char) :
    readClaim ((fmtClaim c).toList ++ rest) = some (c, rest) := by
  rcases c with ⟨key, src, kind, needs⟩
  rw [fmtClaim, readClaim]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  rw [Contract.Literal.literal key (", source: ".toList ++ ((fmtClaimSource src).toList ++
    (", kind: ".toList ++ ((fmtClaimKind kind).toList ++
      (", requires: &[".toList ++ ((joinSep ", " (needs.map Native.quote)).toList ++ ("] }".toList ++ rest)))))))]
  simp only [Option.bind_some, eat_ok]
  rw [claimSource_ok src (", kind: ".toList ++ ((fmtClaimKind kind).toList ++
    (", requires: &[".toList ++ ((joinSep ", " (needs.map Native.quote)).toList ++ ("] }".toList ++ rest)))))]
  simp only [Option.bind_some, eat_ok]
  have hkind : readClaimKind ((fmtClaimKind kind).toList ++
      (", requires: &[".toList ++ ((joinSep ", " (needs.map Native.quote)).toList ++ ("] }".toList ++ rest)))) =
      some (kind, ", requires: &[".toList ++ ((joinSep ", " (needs.map Native.quote)).toList ++ ("] }".toList ++ rest))) := by
    cases kind with
    | strs => rw [fmtClaimKind, readClaimKind, eat_ok]
    | str =>
      rw [fmtClaimKind, readClaimKind]
      have hno : eat "ClaimType::StringList"
          ("ClaimType::String".toList ++ (", requires: &[".toList ++ ((joinSep ", " (needs.map Native.quote)).toList ++ ("] }".toList ++ rest)))) = none := by
        unfold eat; simp
      rw [hno, eat_ok]; rfl
  rw [hkind]
  simp only [Option.bind_some, eat_ok]
  have hbr : "] }".toList = ']' :: " }".toList := rfl
  rw [hbr, List.cons_append]
  have hlen : needs.length <
      ((joinSep ", " (needs.map Native.quote)).toList ++ ']' :: (" }".toList ++ rest)).length + 1 := by
    have hge := joinSep_len_ge Native.quote quote_pos needs
    simp only [List.length_append, String.length_toList]
    omega
  rw [sepList_ok quoted Native.quote Contract.Literal.literal quote_ne_rbracket needs _ _ hlen]
  simp only [Option.bind_some, eat_ok]
  rfl

private theorem claim_ne (c : Spec.IAP.Claim) :
    ∃ ch cs, (fmtClaim c).toList = ch :: cs ∧ ch ≠ ']' :=
  ⟨'C', "laim { name: ".toList ++ (Native.quote c.key).toList ++
    ", source: ".toList ++ (fmtClaimSource c.source).toList ++
    ", kind: ".toList ++ (fmtClaimKind c.kind).toList ++
    ", requires: &[".toList ++ (joinSep ", " (c.needs.map Native.quote)).toList ++ "] }".toList,
    by simp only [fmtClaim, String.toList_append, List.append_assoc]; rfl, by decide⟩

private theorem claim_pos (c : Spec.IAP.Claim) : 0 < (fmtClaim c).length := by
  simp only [fmtClaim, String.length_append]
  have : ("Claim { name: ").length = 14 := rfl
  omega

private theorem provider_ok (s : Spec.IAP.Schema) (rest : List Char) :
    readProvider ((fmtProvider s).toList ++ rest) = some (s, rest) := by
  rcases s with ⟨reg, scopes, fields⟩
  rw [fmtProvider, readProvider]
  simp only [String.toList_append, List.append_assoc, eat_ok, Option.bind_eq_bind, Option.bind_some]
  rw [Contract.Literal.literal reg (", scopes: &[".toList ++ ((joinSep ", " (scopes.map Native.quote)).toList ++
    ("], claims: &[".toList ++ ((joinSep ", " (fields.map fmtClaim)).toList ++ ("] }".toList ++ rest)))))]
  simp only [Option.bind_some, eat_ok]
  have hbr1 : "], claims: &[".toList = ']' :: ", claims: &[".toList := rfl
  have hbr2 : "] }".toList = ']' :: " }".toList := rfl
  rw [hbr1, List.cons_append]
  have hlen1 : scopes.length <
      ((joinSep ", " (scopes.map Native.quote)).toList ++ ']' ::
        (", claims: &[".toList ++ ((joinSep ", " (fields.map fmtClaim)).toList ++ ("] }".toList ++ rest)))).length + 1 := by
    have hge := joinSep_len_ge Native.quote quote_pos scopes
    simp only [List.length_append, String.length_toList]
    omega
  rw [sepList_ok quoted Native.quote Contract.Literal.literal quote_ne_rbracket scopes _ _ hlen1]
  simp only [Option.bind_some, eat_ok]
  rw [hbr2, List.cons_append]
  have hlen2 : fields.length <
      ((joinSep ", " (fields.map fmtClaim)).toList ++ ']' :: (" }".toList ++ rest)).length + 1 := by
    have hge := joinSep_len_ge fmtClaim claim_pos fields
    simp only [List.length_append, String.length_toList]
    omega
  rw [sepList_ok readClaim fmtClaim claim_ok claim_ne fields _ _ hlen2]
  simp only [Option.bind_some, eat_ok]
  rfl

/-- Universal round-trip theorem: `TransformText.readBoth` recovers both the
    decision tables and the exact `ROUTE_REWRITES` table from any rendered
    `site.rs` header followed by arbitrary Rust plumbing (`tail`). -/
theorem readBoth_roundtrip (t : Metadata.Tables Unit) (r : RewriteTable) (tail : String) :
    readBoth (renderHeader t r ++ tail).toUTF8 = some (t, r) := by
  have utf (s : String) : String.fromUTF8? s.toUTF8 = some s := by
    have h : s.toUTF8.IsValidUTF8 := s.isValidUTF8
    simp only [String.fromUTF8?, h, ↓reduceDIte]
    rfl
  have hhosts_ne : ∀ row, ∃ c cs, (fmtHostRow row).toList = c :: cs ∧ c ≠ ']' := fun row =>
    ⟨'&', "[".toList ++ (joinSep ", " (row.map fmtRoutePolicy)).toList ++ "]".toList,
      by simp only [fmtHostRow, String.toList_append, List.append_assoc]; rfl, by decide⟩
  have hpol_ne : ∀ p, ∃ c cs, (fmtPolicyProvider p).toList = c :: cs ∧ c ≠ ']' := fun p => by
    cases p with
    | none => exact ⟨'N', "one".toList, rfl, by decide⟩
    | some j =>
      exact ⟨'S', "ome(ProviderId(".toList ++ (toString j).toList ++ "))".toList,
        by simp only [fmtPolicyProvider, String.toList_append, List.append_assoc]; rfl, by decide⟩
  have hprov_ne : ∀ s, ∃ c cs, (fmtProvider s).toList = c :: cs ∧ c ≠ ']' := fun s =>
    ⟨'P', "roviderSchema { name: ".toList ++ (Native.quote s.registration).toList ++
      ", scopes: &[".toList ++ (joinSep ", " (s.requested.map Native.quote)).toList ++
      "], claims: &[".toList ++ (joinSep ", " (s.fields.map fmtClaim)).toList ++ "] }".toList,
      by simp only [fmtProvider, String.toList_append, List.append_assoc]; rfl, by decide⟩
  have hrw_ne : ∀ row, ∃ c cs, (fmtHostRewrites row).toList = c :: cs ∧ c ≠ ']' := fun row =>
    ⟨'&', "[".toList ++ (joinSep ", " (row.map fmtProxyRoute)).toList ++ "]".toList,
      by simp only [fmtHostRewrites, String.toList_append, List.append_assoc]; rfl, by decide⟩
  have hf1 : t.hosts.length < (renderHeader t r ++ tail).length + 1 := by
    have := fmtBlock_len_ge fmtHostRow t.hosts
    simp only [renderHeader, renderTables, renderRewritesBlock, String.length_append]
    omega
  have hf2 : t.policies.length < (renderHeader t r ++ tail).length + 1 := by
    have := fmtBlock_len_ge fmtPolicyProvider t.policies
    simp only [renderHeader, renderTables, renderRewritesBlock, String.length_append]
    omega
  have hf3 : t.providers.length < (renderHeader t r ++ tail).length + 1 := by
    have := fmtBlock_len_ge fmtProvider t.providers
    simp only [renderHeader, renderTables, renderRewritesBlock, String.length_append]
    omega
  have hf4 : r.length < (renderHeader t r ++ tail).length + 1 := by
    have := fmtBlock_len_ge fmtHostRewrites r
    simp only [renderHeader, renderTables, renderRewritesBlock, String.length_append]
    omega
  let afterProv := rewritesHeader.toList ++ ((fmtBlock fmtHostRewrites r).toList ++ tail.toList)
  let afterPols := providerHeader.toList ++ ((fmtBlock fmtProvider t.providers).toList ++ afterProv)
  let afterHosts := policyHeader.toList ++ ((fmtBlock fmtPolicyProvider t.policies).toList ++ afterPols)
  have h1 := block_ok readHostRow fmtHostRow hostRow_ok hhosts_ne t.hosts afterHosts _ hf1
  have h2 := block_ok readPolicyProvider fmtPolicyProvider policyProvider_ok hpol_ne t.policies afterPols _ hf2
  have h3 := block_ok readProvider fmtProvider provider_ok hprov_ne t.providers afterProv _ hf3
  have h4 := block_ok readHostRewrites fmtHostRewrites hostRewrites_ok hrw_ne r tail.toList _ hf4
  unfold readBoth
  rw [utf]
  simp only [Option.bind_eq_bind, Option.bind_some]
  have hsplit : (renderHeader t r ++ tail).toList =
      fileHeader.toList ++ ((fmtBlock fmtHostRow t.hosts).toList ++ afterHosts) := by
    simp only [renderHeader, renderTables, renderRewritesBlock, afterHosts, afterPols, afterProv,
      String.toList_append, List.append_assoc]
  rw [hsplit, eat_ok, Option.bind_some, h1, Option.bind_some]
  dsimp only [afterHosts]
  rw [eat_ok, Option.bind_some, h2, Option.bind_some]
  dsimp only [afterPols]
  rw [eat_ok, Option.bind_some, h3, Option.bind_some]
  dsimp only [afterProv]
  rw [eat_ok, Option.bind_some, h4, Option.bind_some]
  rfl

/-- `TransformText.read` agrees with `readBoth.map Prod.snd`. -/
theorem read_eq_readBoth (file : ByteArray) :
    read file = (readBoth file).map Prod.snd := by
  unfold read readBoth
  cases String.fromUTF8? file <;> simp
  rename_i s
  cases eat fileHeader s.toList <;> simp
  rename_i xs
  cases block readHostRow (s.length + 1) xs <;> simp
  rename_i p1
  cases eat policyHeader p1.2 <;> simp
  rename_i ys
  cases block readPolicyProvider (s.length + 1) ys <;> simp
  rename_i p2
  cases eat providerHeader p2.2 <;> simp
  rename_i zs
  cases block readProvider (s.length + 1) zs <;> simp
  rename_i p3
  cases eat rewritesHeader p3.2 <;> simp
  rename_i ws
  cases block readHostRewrites (s.length + 1) ws <;> simp

/-- Universal round-trip theorem for `TransformText.read`. -/
theorem roundtrip (t : Metadata.Tables Unit) (r : RewriteTable) (tail : String) :
    read (renderHeader t r ++ tail).toUTF8 = some r := by
  rw [read_eq_readBoth, readBoth_roundtrip]
  rfl

/-- `SiteText.read` continues to recover the exact decision tables on the same
    rendered `site.rs` file containing `ROUTE_REWRITES`, unchanged. -/
theorem siteText_preserved (d : Input Unit) (r : RewriteTable) (tail : String) :
    SiteText.read (renderHeader (Metadata.render d) r ++ tail).toUTF8 =
      some (Metadata.render d) := by
  have h : renderHeader (Metadata.render d) r ++ tail =
      SiteText.renderHeader d ++ (renderRewritesBlock r ++ tail) := by
    simp only [renderHeader, SiteText.renderHeader, String.append_assoc]
  rw [h]
  exact SiteText.roundtrip d (renderRewritesBlock r ++ tail)

end GateStudy.Contract.TransformText
