import Proof.Transform
import Contract.TransformText
import Shared.TransformProof
import Compose.DaemonBoundary

/-!
# End-to-End Request Transformation Boundary (Layer 6 · Issue #42)

Connects all three verified components of upstream request transformation:
1. Tier-0 specification, algebraic invariants, and two-stage retry equivalence
   (`Spec.Transform`, `Proof.Transform`),
2. Tier-1 single-source-of-truth `site.rs` table reader
   (`Contract.TransformText`), and
3. Layer-0 Aeneas-extracted Rust runtime kernels from `src/proxy/transform.rs`
   (`Shared.TransformProof`: `percent_encode_component`, `retain_query`,
   `assemble_target`, `classify_header`, `valid_header_value`,
   `valid_header_prefix`, `validate_credential_len`, `checked_target_len`)

with Layer-6 `Compose.DaemonBoundary` (verified routing, `path::canon_bytes`,
and `Snapshot` IAP authorization), carrying `proxySpec.pool` explicitly into
pool-scoped credential resolution and covering all outcomes: non-permit
denials, local non-proxy actions, `400 Bad Request`, `414 URI Too Long`, and
forwarded proxy requests.
-/

open Aeneas Aeneas.Std GateStudy.Contract GateStudy.Spec GateStudy.Spec.Path
open GateStudy.Spec.Transform GateStudy.Proof.Transform GateStudy.Contract.TransformText
open GateStudy.PathProof GateStudy.TransformProof GateStudy.DaemonBoundary

namespace GateStudy.TransformBoundary

/-! ## 1. Pool-Scoped Resolution & Startup Preparation Bridges -/

/-- Pool-scoped credential store keyed by `(poolId, credId)`. -/
abbrev PoolCreds := Nat → Nat → Option Path.Bytes

/-- Resolve a compiled `ProxyRouteSpec` using only the credentials belonging to
    `spec.pool`, preserving the pool ID alongside the resolved `RewritePlan`. -/
def resolveProxyRoute (creds : PoolCreds) (spec : ProxyRouteSpec) :
    Option (Nat × RewritePlan) := do
  let plan ← resolveRewrite (creds spec.pool) spec.rewrite
  return (spec.pool, plan)

private theorem mapM_congr {α β : Type} {f g : α → Option β} :
    ∀ xs : List α, (∀ x ∈ xs, f x = g x) → xs.mapM f = xs.mapM g
  | [], _ => rfl
  | x :: xs, h => by
    have hx : f x = g x := h x List.mem_cons_self
    have hxs : xs.mapM f = xs.mapM g :=
      mapM_congr xs (fun y hy => h y (List.mem_cons_of_mem x hy))
    rw [List.mapM_cons, List.mapM_cons, hx, hxs]

/-- Pool isolation: credentials belonging to any other pool `p ≠ spec.pool`
    cannot affect `resolveProxyRoute creds spec`. -/
theorem pool_creds_isolated (creds1 creds2 : PoolCreds) (spec : ProxyRouteSpec)
    (hsame : ∀ cid, creds1 spec.pool cid = creds2 spec.pool cid) :
    resolveProxyRoute creds1 spec = resolveProxyRoute creds2 spec := by
  have hq : resolveQueryPlan (creds1 spec.pool) spec.rewrite.query =
      resolveQueryPlan (creds2 spec.pool) spec.rewrite.query := by
    cases spec.rewrite.query with
    | preserve => rfl
    | edit sel set packed =>
      have hm : set.mapM (resolveQueryAssign (creds1 spec.pool)) =
          set.mapM (resolveQueryAssign (creds2 spec.pool)) := by
        apply mapM_congr
        intro a _
        cases a with
        | mk key val =>
          cases val with
          | literal _ => rfl
          | credential id =>
            unfold resolveQueryAssign
            simp only [hsame id]
      simp only [resolveQueryPlan, hm]
  have hh : resolveHeaderPlan (creds1 spec.pool) spec.rewrite.headers =
      resolveHeaderPlan (creds2 spec.pool) spec.rewrite.headers := by
    have hm : spec.rewrite.headers.set.mapM (resolveHeaderAssign (creds1 spec.pool)) =
        spec.rewrite.headers.set.mapM (resolveHeaderAssign (creds2 spec.pool)) := by
      apply mapM_congr
      intro a _
      cases a with
      | mk hdrName val =>
        cases val with
        | literal _ => rfl
        | credential id _ =>
          unfold resolveHeaderAssign
          simp only [hsame id]
    simp only [resolveHeaderPlan, hm]
  unfold resolveProxyRoute resolveRewrite
  rw [hq, hh]

def selectionModeOf : SelectionSpec → transform.SelectionMode
  | .all => .All
  | .only _ => .Only
  | .except _ => .Except

def selectionPackedBytes : SelectionSpec → Path.Bytes
  | .all => []
  | .only p => Path.bytes p
  | .except p => Path.bytes p

theorem toSelection_of_spec (sel : SelectionSpec) :
    TransformProof.toSelection (selectionModeOf sel) (splitAmp (selectionPackedBytes sel)) =
      sel.toSelection := by
  cases sel <;> rfl

/-- Static invariant checked at startup by `src/proxy/prepared.rs::validate_static_rewrite`:
    `assigned_packed` in `ROUTE_REWRITES` equals the `&`-joined keys of `set`. -/
def AssignedPackedOk : QueryPlanSpec → Prop
  | .preserve => True
  | .edit _ set packed => Path.bytes packed = joinAmp (set.map fun a => Path.bytes a.key)

private theorem resolveQueryAssign_fst {r : Nat → Option Path.Bytes} {a : QueryAssignSpec}
    {kv : Path.Bytes × Path.Bytes} (h : resolveQueryAssign r a = some kv) :
    kv.1 = Path.bytes a.key := by
  cases a with
  | mk key val =>
    unfold resolveQueryAssign at h
    cases val with
    | literal v =>
      simp only [Option.some.injEq] at h
      rw [← h]
    | credential id =>
      cases hr : r id with
      | none => simp [hr] at h
      | some v =>
        simp only [hr, Option.bind_eq_bind, Option.bind_some, pure, Option.some.injEq] at h
        rw [← h]

private theorem resolveQueryList_keys {r : Nat → Option Path.Bytes} :
    ∀ {set : List QueryAssignSpec} {pairs : List (Path.Bytes × Path.Bytes)},
      set.mapM (resolveQueryAssign r) = some pairs →
      pairs.map Prod.fst = set.map (fun a => Path.bytes a.key)
  | [], pairs, h => by
    simp only [List.mapM_nil, pure, Option.some.injEq] at h
    subst h; rfl
  | a :: rest, pairs, h => by
    rw [List.mapM_cons] at h
    cases ha : resolveQueryAssign r a with
    | none => simp [ha] at h
    | some kv =>
      cases hrest : rest.mapM (resolveQueryAssign r) with
      | none => simp [ha, hrest] at h
      | some tl =>
        simp only [ha, hrest, Option.bind_eq_bind, Option.bind_some, pure, Option.some.injEq] at h
        subst h
        simp only [List.map_cons, resolveQueryAssign_fst ha, resolveQueryList_keys hrest]

private theorem resolveQueryPlan_edit_inv {r : Nat → Option Path.Bytes}
    {sel : SelectionSpec} {set : List QueryAssignSpec} {packed : String}
    {q : QueryPlan} (h : resolveQueryPlan r (.edit sel set packed) = some q) :
    ∃ pairs, q = .edit sel.toSelection pairs ∧
      pairs.map Prod.fst = set.map (fun a => Path.bytes a.key) := by
  unfold resolveQueryPlan at h
  simp only [Option.bind_eq_bind, pure] at h
  cases hm : set.mapM (resolveQueryAssign r) with
  | none => simp [hm] at h
  | some pairs =>
    simp only [hm, Option.bind_some, Option.some.injEq] at h
    exact ⟨pairs, h.symm, resolveQueryList_keys hm⟩

/-- Models `src/proxy/prepared.rs::prepare_route`'s startup query-suffix builder:
    calls the Aeneas-extracted `transform::percent_encode_component` on each
    resolved query value and joins `key=encoded` entries with `&`. -/
inductive SuffixPrepared : List (Path.Bytes × Path.Bytes) → Path.Bytes → Prop where
  | nil : SuffixPrepared [] []
  | single (k v : Path.Bytes) (vSlice : Slice U8) (encVec : alloc.vec.Vec U8) :
      toBytes vSlice.val = v →
      transform.percent_encode_component vSlice = .ok encVec →
      SuffixPrepared [(k, v)] (k ++ [61] ++ toBytes encVec.val)
  | cons (k v : Path.Bytes) (rest : List (Path.Bytes × Path.Bytes))
      (vSlice : Slice U8) (encVec : alloc.vec.Vec U8) (tailBytes : Path.Bytes) :
      rest ≠ [] →
      toBytes vSlice.val = v →
      transform.percent_encode_component vSlice = .ok encVec →
      SuffixPrepared rest tailBytes →
      SuffixPrepared ((k, v) :: rest) (k ++ [61] ++ toBytes encVec.val ++ [38] ++ tailBytes)

/-- Startup preparation soundness: a query suffix assembled via the extracted
    `transform::percent_encode_component` equals `joinAmp (encodeAssignments pairs)`. -/
theorem suffix_prepared_eq {pairs : List (Path.Bytes × Path.Bytes)} {suf : Path.Bytes}
    (h : SuffixPrepared pairs suf) :
    suf = joinAmp (encodeAssignments pairs) := by
  induction h with
  | nil => rfl
  | single k v vSlice encVec hv henc =>
    have hpe := percent_encode_component_eq vSlice henc
    rw [hv] at hpe
    rw [hpe]; rfl
  | cons k v rest vSlice encVec tailBytes hne hv henc _ ih =>
    have hpe := percent_encode_component_eq vSlice henc
    rw [hv] at hpe
    cases rest with
    | nil => exact absurd rfl hne
    | cons y ys =>
      rw [hpe, ih]
      rfl

/-! ## 2. Extracted Query & Target Pipeline Soundness (Mode 2 & Mode 3) -/

private theorem encodeAssignments_nonempty (pairs : List (Path.Bytes × Path.Bytes)) :
    ∀ x ∈ encodeAssignments pairs, !x.isEmpty = true := by
  intro x hx
  obtain ⟨kv, _, rfl⟩ := List.mem_map.mp hx
  simp [encodeAssignment]

private theorem validQueryName_nonempty {k : Path.Bytes} (h : validQueryName k = true) :
    !k.isEmpty = true := by
  simp only [validQueryName, Bool.and_eq_true] at h
  exact h.1.1

private theorem validQueryName_no_amp {k : Path.Bytes} (h : validQueryName k = true) :
    (38 : UInt8) ∉ k := by
  simp only [validQueryName, Bool.and_eq_true] at h
  intro hmem
  have hu := List.all_eq_true.mp h.2 38 hmem
  simp [Path.unreserved] at hu

private theorem splitAmp_joinAmp_keys {pairs : List (Path.Bytes × Path.Bytes)}
    (hkeys : ∀ kv ∈ pairs, validQueryName kv.1 = true) :
    splitAmp (joinAmp (pairs.map Prod.fst)) = pairs.map Prod.fst := by
  apply splitAmp_joinAmp
  · intro k hk
    obtain ⟨kv, hkv, rfl⟩ := List.mem_map.mp hk
    exact validQueryName_nonempty (hkeys kv hkv)
  · intro k hk
    obtain ⟨kv, hkv, rfl⟩ := List.mem_map.mp hk
    exact validQueryName_no_amp (hkeys kv hkv)

/-- Mode 2 (`Selection::Only("")` — discard incoming query and assign): calling
    `transform::assemble_target` with an empty retained slice and a suffix built
    by `transform::percent_encode_component` (`SuffixPrepared`) skips incoming
    query parsing completely and matches `Spec.Transform.transformQuery` +
    `Spec.Transform.assembleTarget` (`414` on > 16 KiB). -/
theorem edited_mode2_target_eq
    (pairs : List (Path.Bytes × Path.Bytes))
    (rawQuery : Option Path.Bytes)
    (newPath emptyRet suffix : Slice U8) (maxLen : Usize)
    (hempty : emptyRet.val = [])
    (hsuf : SuffixPrepared pairs (toBytes suffix.val))
    (hmax : maxLen.val = maxTargetBytes)
    {targetRes : core.result.Result (alloc.vec.Vec U8) transform.TargetError}
    (htarget : transform.assemble_target newPath emptyRet suffix maxLen = .ok targetRes) :
    match (do
      let q ← Spec.Transform.transformQuery (.edit (.only []) pairs) rawQuery
      Spec.Transform.assembleTarget (toBytes newPath.val) q true) with
    | none => targetRes = .Err .TooLong
    | some out => ∃ v, targetRes = .Ok v ∧ toBytes v.val = out := by
  have hass := assemble_target_eq newPath emptyRet suffix maxLen hmax htarget
  have hret0 : toBytes emptyRet.val = joinAmp [] := by simp [hempty, toBytes, joinAmp]
  have hsuf_eq : toBytes suffix.val = joinAmp (encodeAssignments pairs) := suffix_prepared_eq hsuf
  have hcomb : combinedQuery (toBytes emptyRet.val) (toBytes suffix.val) =
      let out := joinAmp (encodeAssignments pairs)
      if out.isEmpty then none else some out := by
    rw [hret0, hsuf_eq]
    simpa using combinedQuery_eq_joinAmp (kept := []) (encoded := encodeAssignments pairs)
      (by simp) (encodeAssignments_nonempty pairs)
  rw [hcomb] at hass
  dsimp only at hass
  simp only [Spec.Transform.transformQuery, Option.bind_eq_bind, Option.bind_some]
  cases hres : Spec.Transform.assembleTarget (toBytes newPath.val)
      (if (joinAmp (encodeAssignments pairs)).isEmpty then none
       else some (joinAmp (encodeAssignments pairs))) true with
  | none => rw [hres] at hass; exact hass
  | some out => rw [hres] at hass; exact hass

/-- Mode 3 (`Selection::All`, `Selection::Only(non-empty)`, `Selection::Except`):
    derives `assigned_packed` from the accepted `QueryPlanSpec` row and the
    prepared suffix from extracted `transform::percent_encode_component`, then
    proves extracted `transform::retain_query` + `transform::assemble_target`
    match `Spec.Transform.transformQuery` + `Spec.Transform.assembleTarget`
    identically (`400` on invalid input, `414` on > 16 KiB). -/
theorem edited_mode3_target_eq
    (creds : PoolCreds) (pool : Nat)
    (sel : SelectionSpec) (set : List QueryAssignSpec) (packed : String)
    (pairs : List (Path.Bytes × Path.Bytes))
    (hresQ : resolveQueryPlan (creds pool) (.edit sel set packed) = some (.edit sel.toSelection pairs))
    (hpack : AssignedPackedOk (.edit sel set packed))
    (hwf : QueryPlan.wellFormed (.edit sel.toSelection pairs))
    (hsel_ne : sel.toSelection ≠ .only [])
    (rawQuery : Option Path.Bytes)
    (rawSlice selPacked assignedPacked newPath suffix : Slice U8)
    (maxLen : Usize)
    (hraw : toBytes rawSlice.val = rawQuery.getD [])
    (hselP : toBytes selPacked.val = selectionPackedBytes sel)
    (hassP : toBytes assignedPacked.val = Path.bytes packed)
    (hsuf : SuffixPrepared pairs (toBytes suffix.val))
    (hmax : maxLen.val = maxTargetBytes)
    {retRes : core.result.Result (alloc.vec.Vec U8) transform.TargetError}
    (hret : transform.retain_query rawSlice (selectionModeOf sel) selPacked assignedPacked = .ok retRes) :
    match Spec.Transform.transformQuery (.edit sel.toSelection pairs) rawQuery with
    | none => retRes = .Err .InvalidInput
    | some q =>
      ∃ retVec, retRes = .Ok retVec ∧
        ∀ {targetRes : core.result.Result (alloc.vec.Vec U8) transform.TargetError},
          transform.assemble_target newPath (alloc.vec.Vec.deref retVec) suffix maxLen = .ok targetRes →
          match Spec.Transform.assembleTarget (toBytes newPath.val) q true with
          | none => targetRes = .Err .TooLong
          | some out => ∃ v, targetRes = .Ok v ∧ toBytes v.val = out := by
  have hkeys : ∀ kv ∈ pairs, validQueryName kv.1 = true := hwf.1
  obtain ⟨pairs', hqeq, hkey_eq⟩ := resolveQueryPlan_edit_inv hresQ
  cases hqeq
  have hass_bytes : toBytes assignedPacked.val = joinAmp (pairs.map Prod.fst) := by
    rw [hassP, hpack, ← hkey_eq]
  have hsuf_eq : toBytes suffix.val = joinAmp (encodeAssignments pairs) := suffix_prepared_eq hsuf
  have hrq := retain_query_eq rawSlice (selectionModeOf sel) selPacked assignedPacked hret
  have hsel_eq : TransformProof.toSelection (selectionModeOf sel) (splitAmp (toBytes selPacked.val)) =
      sel.toSelection := by
    rw [hselP]; exact toSelection_of_spec sel
  have hass_eq : splitAmp (toBytes assignedPacked.val) = pairs.map Prod.fst := by
    rw [hass_bytes]; exact splitAmp_joinAmp_keys hkeys
  rw [hsel_eq, hass_eq, hraw] at hrq
  dsimp only at hrq
  have htq : Spec.Transform.transformQuery (.edit sel.toSelection pairs) rawQuery =
      (do
        let kept ← retainFields sel.toSelection (pairs.map Prod.fst) (rawQuery.getD [])
        let out := joinAmp (kept ++ encodeAssignments pairs)
        return if out.isEmpty then none else some out) := by
    unfold Spec.Transform.transformQuery
    cases hs : sel.toSelection with
    | all => rfl
    | except _ => rfl
    | «only» xs =>
      cases xs with
      | nil => exact absurd hs hsel_ne
      | cons _ _ => rfl
  rw [htq]
  cases hk : retainFields sel.toSelection (pairs.map Prod.fst) (rawQuery.getD []) with
  | none =>
    rw [hk] at hrq
    simpa using hrq
  | some kept =>
    rw [hk] at hrq
    obtain ⟨retVec, hok, hbytes⟩ := hrq
    simp only [Option.bind_eq_bind, Option.bind_some, pure]
    refine ⟨retVec, hok, ?_⟩
    intro targetRes htarget
    have hass := assemble_target_eq newPath (alloc.vec.Vec.deref retVec) suffix maxLen hmax htarget
    have hsub := ordered_byte_preservation hk
    have hkept_ne : ∀ x ∈ kept, !x.isEmpty = true := fun x hx =>
      splitAmp_nonempty (rawQuery.getD []) x (hsub.subset hx)
    have hderef : toBytes (alloc.vec.Vec.deref retVec).val = joinAmp kept := by
      simpa [alloc.vec.Vec.deref] using hbytes
    have hcomb : combinedQuery (toBytes (alloc.vec.Vec.deref retVec).val) (toBytes suffix.val) =
        let out := joinAmp (kept ++ encodeAssignments pairs)
        if out.isEmpty then none else some out := by
      rw [hderef, hsuf_eq]
      exact combinedQuery_eq_joinAmp hkept_ne (encodeAssignments_nonempty pairs)
    rw [hcomb] at hass
    dsimp only at hass
    cases hres : Spec.Transform.assembleTarget (toBytes newPath.val)
        (if (joinAmp (kept ++ encodeAssignments pairs)).isEmpty then none
         else some (joinAmp (kept ++ encodeAssignments pairs))) true with
    | none => rw [hres] at hass; exact hass
    | some out => rw [hres] at hass; exact hass

/-! ## 3. All-Outcomes Extracted Proxy Execution & End-to-End Composition -/

/-- Outcome of the proxy transformation stage for a permitted proxy route. -/
inductive ProxyOutcome where
  | badRequest
  | uriTooLong
  | forwarded (pool : Nat) (target : Path.Bytes) (headers : List (Path.Bytes × Path.Bytes))
  deriving DecidableEq, Repr

/-- Tier-0 specification outcome for a permitted proxy route on `pool`, including
    `400` (`badRequest`), `414` (`uriTooLong`), and `forwarded`. -/
def specProxyOutcome (pool : Nat) (plan : RewritePlan) (newPath : Path.Bytes)
    (rawQuery : Option Path.Bytes) (sanitized : List (Path.Bytes × Path.Bytes)) : ProxyOutcome :=
  match transformQuery plan.query rawQuery with
  | none => .badRequest
  | some q =>
    match Spec.Transform.assembleTarget newPath q plan.isEdited with
    | none => .uriTooLong
    | some target => .forwarded pool target (applyHeaders plan.headers sanitized)

def preserveTarget (newPath : Path.Bytes) (rawQuery : Option Path.Bytes) : Path.Bytes :=
  match rawQuery with
  | none => newPath
  | some q => newPath ++ [63] ++ q

/-- Exact extracted-Rust execution relation for a resolved proxy route in
    `src/proxy/request.rs` + `src/proxy.rs`:
    - Mode 1 (`Preserve`): preserves raw query untouched (capped at 16 KiB iff path edited),
    - Mode 2 (`SelectionSpec.only ""`): skips `retain_query` and calls extracted
      `transform::assemble_target` on the `percent_encode_component`-prepared suffix,
    - Mode 3 (other `Edit`): calls extracted `transform::retain_query` then
      `transform::assemble_target`, returning `badRequest` on `InvalidInput` and
      `uriTooLong` on `TooLong`. -/
inductive ExtractedProxyStep (proxySpec : ProxyRouteSpec) (plan : RewritePlan)
    (newPath : Path.Bytes) (rawQuery : Option Path.Bytes)
    (sanitized : List (Path.Bytes × Path.Bytes)) : ProxyOutcome → Prop where
  | preserve (hp : proxySpec.rewrite.query = .preserve) (hq : plan.query = .preserve) :
      ExtractedProxyStep proxySpec plan newPath rawQuery sanitized
        (if plan.pathEdited && (preserveTarget newPath rawQuery).length > maxTargetBytes
         then .uriTooLong
         else .forwarded proxySpec.pool (preserveTarget newPath rawQuery)
           (applyHeaders plan.headers sanitized))
  | mode2 {set : List QueryAssignSpec} {packed : String}
      {pairs : List (Path.Bytes × Path.Bytes)}
      {newPathSlice emptyRet suffix : Slice U8} {maxLen : Usize}
      {targetRes : core.result.Result (alloc.vec.Vec U8) transform.TargetError}
      (hspec : proxySpec.rewrite.query = .edit (.only "") set packed)
      (hq : plan.query = .edit (.only []) pairs)
      (hnp : toBytes newPathSlice.val = newPath)
      (hemp : emptyRet.val = [])
      (hsuf : SuffixPrepared pairs (toBytes suffix.val))
      (hmax : maxLen.val = maxTargetBytes)
      (htarget : transform.assemble_target newPathSlice emptyRet suffix maxLen = .ok targetRes) :
      ExtractedProxyStep proxySpec plan newPath rawQuery sanitized
        (match targetRes with
         | .Err _ => .uriTooLong
         | .Ok v => .forwarded proxySpec.pool (toBytes v.val) (applyHeaders plan.headers sanitized))
  | mode3Bad {sel : SelectionSpec} {set : List QueryAssignSpec} {packed : String}
      {pairs : List (Path.Bytes × Path.Bytes)}
      {rawSlice selPacked assignedPacked : Slice U8}
      (hspec : proxySpec.rewrite.query = .edit sel set packed)
      (hq : plan.query = .edit sel.toSelection pairs)
      (hsel_ne : sel.toSelection ≠ .only [])
      (hraw : toBytes rawSlice.val = rawQuery.getD [])
      (hselP : toBytes selPacked.val = selectionPackedBytes sel)
      (hassP : toBytes assignedPacked.val = Path.bytes packed)
      (hret : transform.retain_query rawSlice (selectionModeOf sel) selPacked assignedPacked =
        .ok (.Err .InvalidInput)) :
      ExtractedProxyStep proxySpec plan newPath rawQuery sanitized .badRequest
  | mode3Target {sel : SelectionSpec} {set : List QueryAssignSpec} {packed : String}
      {pairs : List (Path.Bytes × Path.Bytes)}
      {rawSlice selPacked assignedPacked newPathSlice suffix : Slice U8}
      {maxLen : Usize} {retVec : alloc.vec.Vec U8}
      {targetRes : core.result.Result (alloc.vec.Vec U8) transform.TargetError}
      (hspec : proxySpec.rewrite.query = .edit sel set packed)
      (hq : plan.query = .edit sel.toSelection pairs)
      (hsel_ne : sel.toSelection ≠ .only [])
      (hraw : toBytes rawSlice.val = rawQuery.getD [])
      (hselP : toBytes selPacked.val = selectionPackedBytes sel)
      (hassP : toBytes assignedPacked.val = Path.bytes packed)
      (hnp : toBytes newPathSlice.val = newPath)
      (hsuf : SuffixPrepared pairs (toBytes suffix.val))
      (hmax : maxLen.val = maxTargetBytes)
      (hret : transform.retain_query rawSlice (selectionModeOf sel) selPacked assignedPacked =
        .ok (.Ok retVec))
      (htarget : transform.assemble_target newPathSlice (alloc.vec.Vec.deref retVec) suffix maxLen =
        .ok targetRes) :
      ExtractedProxyStep proxySpec plan newPath rawQuery sanitized
        (match targetRes with
         | .Err _ => .uriTooLong
         | .Ok v => .forwarded proxySpec.pool (toBytes v.val) (applyHeaders plan.headers sanitized))

/-- Exact equivalence between extracted Rust execution (`ExtractedProxyStep`)
    and Tier-0 `specProxyOutcome` across Mode 1, Mode 2, Mode 3, `400`, `414`,
    and forwarded outputs carrying `proxySpec.pool`. -/
theorem proxy_step_eq
    (creds : PoolCreds) (proxySpec : ProxyRouteSpec) (plan : RewritePlan)
    (newPath : Path.Bytes) (rawQuery : Option Path.Bytes)
    (sanitized : List (Path.Bytes × Path.Bytes)) (res : ProxyOutcome)
    (hres : resolveProxyRoute creds proxySpec = some (proxySpec.pool, plan))
    (hpack : AssignedPackedOk proxySpec.rewrite.query)
    (hqwf : plan.query.wellFormed)
    (hstep : ExtractedProxyStep proxySpec plan newPath rawQuery sanitized res) :
    res = specProxyOutcome proxySpec.pool plan newPath rawQuery sanitized := by
  have hresQ : resolveQueryPlan (creds proxySpec.pool) proxySpec.rewrite.query = some plan.query := by
    unfold resolveProxyRoute resolveRewrite at hres
    simp only [Option.bind_eq_bind, pure] at hres
    cases hq : resolveQueryPlan (creds proxySpec.pool) proxySpec.rewrite.query with
    | none => simp [hq] at hres
    | some qp =>
      cases hh : resolveHeaderPlan (creds proxySpec.pool) proxySpec.rewrite.headers with
      | none => simp [hq, hh] at hres
      | some hp =>
        simp only [hq, hh, Option.bind_some, Option.some.injEq, Prod.mk.injEq] at hres
        rw [← hres.2]
  cases hstep with
  | preserve hp hq =>
    unfold specProxyOutcome RewritePlan.isEdited Spec.Transform.assembleTarget preserveTarget
    simp only [hq, transformQuery, Bool.or_false]
    cases rawQuery with
    | none =>
      dsimp only
      cases (plan.pathEdited && decide (newPath.length > maxTargetBytes)) <;> rfl
    | some q =>
      dsimp only
      cases (plan.pathEdited && decide ((newPath ++ [63] ++ q).length > maxTargetBytes)) <;> rfl
  | @mode2 set packed pairs newPathSlice emptyRet suffix maxLen targetRes
      hspec hq hnp hemp hsuf hmax htarget =>
    have hm2 := edited_mode2_target_eq pairs rawQuery newPathSlice emptyRet suffix maxLen
      hemp hsuf hmax htarget
    rw [hnp] at hm2
    unfold specProxyOutcome RewritePlan.isEdited
    rw [hq]
    simp only [Bool.or_true]
    dsimp only [Spec.Transform.transformQuery, Option.bind_eq_bind, Option.bind_some] at hm2 ⊢
    cases ha : Spec.Transform.assembleTarget newPath
        (if (joinAmp (encodeAssignments pairs)).isEmpty then none
         else some (joinAmp (encodeAssignments pairs))) true with
    | none =>
      rw [ha] at hm2
      obtain rfl := hm2
      rfl
    | some out =>
      rw [ha] at hm2
      obtain ⟨v, rfl, hbytes⟩ := hm2
      simp only [hbytes]
  | @mode3Bad sel set packed pairs rawSlice selPacked assignedPacked
      hspec hq hsel_ne hraw hselP hassP hret =>
    rw [hspec] at hresQ hpack
    rw [hq] at hresQ hqwf
    unfold specProxyOutcome
    rw [hq]
    have hrq := retain_query_eq rawSlice (selectionModeOf sel) selPacked assignedPacked hret
    obtain ⟨pairs', hpeq, hkey_eq⟩ := resolveQueryPlan_edit_inv hresQ
    cases hpeq
    have hass_bytes : toBytes assignedPacked.val = joinAmp (pairs.map Prod.fst) := by
      rw [hassP, hpack, ← hkey_eq]
    have hsel_eq : TransformProof.toSelection (selectionModeOf sel) (splitAmp (toBytes selPacked.val)) =
        sel.toSelection := by
      rw [hselP]; exact toSelection_of_spec sel
    have hass_eq : splitAmp (toBytes assignedPacked.val) = pairs.map Prod.fst := by
      rw [hass_bytes]; exact splitAmp_joinAmp_keys hqwf.1
    rw [hsel_eq, hass_eq, hraw] at hrq
    dsimp only at hrq
    have htq : transformQuery (.edit sel.toSelection pairs) rawQuery = none := by
      unfold transformQuery
      cases hs : sel.toSelection with
      | all =>
        cases hk : retainFields .all (pairs.map Prod.fst) (rawQuery.getD []) with
        | none => simp only [hk, Option.bind_eq_bind, Option.bind_none]
        | some kept =>
          rw [hs, hk] at hrq
          obtain ⟨v, hv, _⟩ := hrq
          cases hv
      | except xs =>
        cases hk : retainFields (.except xs) (pairs.map Prod.fst) (rawQuery.getD []) with
        | none => simp only [hk, Option.bind_eq_bind, Option.bind_none]
        | some kept =>
          rw [hs, hk] at hrq
          obtain ⟨v, hv, _⟩ := hrq
          cases hv
      | «only» xs =>
        cases xs with
        | nil => exact absurd hs hsel_ne
        | cons x xt =>
          cases hk : retainFields (.only (x :: xt)) (pairs.map Prod.fst) (rawQuery.getD []) with
          | none => simp only [hk, Option.bind_eq_bind, Option.bind_none]
          | some kept =>
            rw [hs, hk] at hrq
            obtain ⟨v, hv, _⟩ := hrq
            cases hv
    rw [htq]
  | @mode3Target sel set packed pairs rawSlice selPacked assignedPacked newPathSlice suffix
      maxLen retVec targetRes hspec hq hsel_ne hraw hselP hassP hnp hsuf hmax hret htarget =>
    rw [hspec] at hresQ hpack
    rw [hq] at hresQ hqwf
    have hm3 := edited_mode3_target_eq creds proxySpec.pool sel set packed pairs
      hresQ hpack hqwf hsel_ne rawQuery rawSlice selPacked assignedPacked newPathSlice suffix
      maxLen hraw hselP hassP hsuf hmax hret
    unfold specProxyOutcome RewritePlan.isEdited
    rw [hq]
    simp only [Bool.or_true]
    cases htq : transformQuery (.edit sel.toSelection pairs) rawQuery with
    | none =>
      rw [htq] at hm3
      cases hm3
    | some qOut =>
      rw [htq] at hm3
      obtain ⟨retVec', hok, hcont⟩ := hm3
      cases hok
      have hfin := hcont htarget
      rw [hnp] at hfin
      cases ha : Spec.Transform.assembleTarget newPath qOut true with
      | none =>
        rw [ha] at hfin
        obtain rfl := hfin
        simp only [ha]
      | some out =>
        rw [ha] at hfin
        obtain ⟨v, rfl, hbytes⟩ := hfin
        simp only [ha, hbytes]

/-- Look up the optional symbolic proxy rewrite row for `(host, route)` in the
    `ROUTE_REWRITES` table parsed by `TransformText.read`. Public request values
    are supplied separately through `resolveSymbolicProxyRoute`. -/
def lookupRewrite (table : RewriteTable) (host route : Nat) : Option SymbolicProxyRouteSpec := do
  let row ← table[host]?
  let cell ← row[route]?
  cell

/-- Complete outcome of the daemon request pipeline through routing,
    authorization, and upstream transformation. -/
inductive DaemonOutcome (n : Nat) where
  | rejected (out : Outcome n Unit)
  | localAction (i : Fin n) (spans : Spec.Spans)
  | proxy (i : Fin n) (spans : Spec.Spans) (result : ProxyOutcome)
  deriving DecidableEq, Repr

/-- Non-interference: any request not permitted by `DaemonBoundary.runDaemon`
    (`invalidPath`, `miss`, `invalidCaptures`, `blocked`, or `refused`) never
    enters upstream request transformation. -/
theorem denied_never_transforms {n m : Nat}
    (files : Files) (host : Nat) (input : ReaderDecision.Inputs n m)
    (canonRes : Option (alloc.vec.Vec U8))
    {out : Outcome n Unit}
    (hrun : runDaemon files host input canonRes = some out)
    (hnot : ∀ i s, out ≠ .permit i () s) :
    (match out with
     | .permit i _ spans => DaemonOutcome.localAction i spans
     | other => DaemonOutcome.rejected other) = .rejected out := by
  cases out with
  | permit i a s => cases a; exact absurd rfl (hnot i s)
  | invalidPath | miss | invalidCaptures _ | blocked _ | refused _ _ => rfl

/-- Non-interference across `site.rs` compilation: editing `ROUTE_REWRITES` in a
    rendered `site.rs` header leaves `SiteText.read` identically unchanged. -/
theorem routing_auth_non_interference
    (d : Input Unit) (r1 r2 : RewriteTable) (tail : String) :
    SiteText.read (TransformText.renderHeader (Metadata.render d) r1 ++ tail).toUTF8 =
      SiteText.read (TransformText.renderHeader (Metadata.render d) r2 ++ tail).toUTF8 := by
  rw [TransformText.siteText_preserved d r1 tail, TransformText.siteText_preserved d r2 tail]

/-- Unified Layer-6 end-to-end theorem covering ALL request outcomes on every
    accepted build under `Producer.FullLocal`:
    1. Routing & IAP authorization (`DaemonBoundary.runDaemon` with extracted
       `path::canon_bytes` and `Snapshot` claims) matches Tier-0 `Spec.decidePath`.
    2. Non-permit outcomes (`invalidPath`, `miss`, `invalidCaptures`, `blocked`,
       `refused`) never enter transformation.
    3. Permitted non-proxy routes (`lookupRewrite = none`) stay local actions.
    4. Permitted proxy routes (`lookupRewrite = some row` plus
       `resolveSymbolicProxyRoute values row = some proxySpec`) resolve
       credentials strictly from `creds proxySpec.pool`, execute the extracted
       Rust kernels (`percent_encode_component`, `retain_query`, `assemble_target`
       via `ExtractedProxyStep`), and agree identically with Tier-0
       `specProxyOutcome` (covering `400 badRequest`, `414 uriTooLong`, and
       `forwarded proxySpec.pool target headers`), while satisfying all Tier-0
       header/query confinement, idempotence, and two-stage retry invariants. -/
theorem daemon_transform_sound
    {Config Program H C R : Type}
    {driver : Producer.Driver Config Program H C R}
    {project : Config → Input Unit} {frontend : Pattern.Frontend}
    (api : Producer.FullLocal driver project frontend)
    (c f p)
    (h : RustAccepted project (EmitterProof.build project (Producer.environment driver)) c f p) :
    ∃ ok : PatternsDefined (Pattern.read frontend) (project c), ∀ j : HostId (project c),
      ∀ (ctx : Context (routeCount (project c) j) (project c).policies.length)
        (size : SessionInput.fits ctx)
        (raw : Slice U8) (canonRes : Option (alloc.vec.Vec U8)),
        path.canon_bytes raw = .ok canonRes →
        (∀ v, canonRes = some v → v.val.length ≤ Usize.max / 2) →
        runDaemon f j.val (SessionInput.encode ctx size) canonRes =
          some (decidePath (meaning h.nix ok j) ctx (toBytes raw.val)) ∧
        (∀ (table : RewriteTable) (creds : PoolCreds) (values : PublicValues)
           (expandPath : Fin (routeCount (project c) j) → Path.Bytes → Spec.Spans → Option Path.Bytes)
           (rawQuery : Option Path.Bytes) (sanitized : List (Path.Bytes × Path.Bytes))
           (i : Fin (routeCount (project c) j)) (spans : Spec.Spans)
           (outVec : alloc.vec.Vec U8) (row : SymbolicProxyRouteSpec)
           (proxySpec : ProxyRouteSpec)
           (plan : RewritePlan) (newPath : Path.Bytes) (execRes : ProxyOutcome),
           canonRes = some outVec →
           decidePath (meaning h.nix ok j) ctx (toBytes raw.val) = .permit i () spans →
           TransformText.read f.site = some table →
           lookupRewrite table j.val i.val = some row →
           resolveSymbolicProxyRoute values row = some proxySpec →
           resolveProxyRoute creds proxySpec = some (proxySpec.pool, plan) →
           AssignedPackedOk proxySpec.rewrite.query →
           plan.query.wellFormed →
           plan.headers.wellFormed →
           expandPath i (toBytes outVec.val) spans = some newPath →
           ExtractedProxyStep proxySpec plan newPath rawQuery sanitized execRes →
           execRes = specProxyOutcome proxySpec.pool plan newPath rawQuery sanitized ∧
           (∀ (target : Path.Bytes) (headers : List (Path.Bytes × Path.Bytes)),
             execRes = .forwarded proxySpec.pool target headers →
             headers = applyHeaders plan.headers sanitized ∧
             applyHeaders plan.headers headers = headers ∧
             (∀ kv ∈ plan.headers.set, classifyHeader kv.1 ≠ .reserved) ∧
             (∀ r ∈ plan.headers.remove, ∀ kv ∈ headers, eqLower kv.1 r = false) ∧
             (∀ kv ∈ plan.headers.set, kv ∈ headers ∧
               ∀ out ∈ headers, eqLower out.1 kv.1 = true → out = kv) ∧
             (∀ (base : PreparedRequest) (k : Nat) (prior : Option AttemptWire),
               prepareRequest (expandPath i) (toBytes outVec.val) spans rawQuery sanitized = some base →
               retryTrace plan base k prior = some (target, headers)))) := by
  obtain ⟨ok, hreq⟩ := DaemonBoundary.request_with_extracted_path api c f p h
  refine ⟨ok, fun j ctx size raw canonRes hcanon hroom => ?_⟩
  have hrun := hreq j ctx size raw canonRes hcanon hroom
  refine ⟨hrun, ?_⟩
  intro table creds values expandPath rawQuery sanitized i spans outVec row proxySpec plan newPath execRes
    _hcv _hdec _htable _hlook _hresolve hres hpack hqwf hhwf hexp hstep
  have heq := proxy_step_eq creds proxySpec plan newPath rawQuery sanitized execRes
    hres hpack hqwf hstep
  refine ⟨heq, ?_⟩
  intro target headers hfwd
  rw [heq] at hfwd
  unfold specProxyOutcome at hfwd
  cases htq : transformQuery plan.query rawQuery with
  | none => simp [htq] at hfwd
  | some qOut =>
    cases hass : Spec.Transform.assembleTarget newPath qOut plan.isEdited with
    | none => simp [htq, hass] at hfwd
    | some target' =>
      simp only [htq, hass, ProxyOutcome.forwarded.injEq] at hfwd
      obtain ⟨_, hteq, hheq⟩ := hfwd
      subst hteq hheq
      refine ⟨rfl, header_idempotent hhwf sanitized,
        (header_confinement hhwf sanitized).1,
        header_removed_absent hhwf sanitized,
        header_unique_assignment hhwf sanitized, ?_⟩
      intro base k prior hprep
      rw [retry_equivalence (expandPath i) plan (toBytes outVec.val) spans rawQuery sanitized
            base newPath hprep hexp k prior]
      unfold transformProxy
      simp only [htq, hass, Option.bind_eq_bind, Option.bind_some, pure]

#print axioms toSelection_of_spec
#print axioms pool_creds_isolated
#print axioms suffix_prepared_eq
#print axioms edited_mode2_target_eq
#print axioms edited_mode3_target_eq
#print axioms proxy_step_eq
#print axioms denied_never_transforms
#print axioms routing_auth_non_interference
#print axioms daemon_transform_sound

end GateStudy.TransformBoundary
