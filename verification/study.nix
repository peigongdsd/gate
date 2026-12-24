# Opt-in proof development. The existing spec and policy CI targets do
# not import this file or any of the modules below.
{ pkgs, module ? null, tagged ? false }:
let
  base = import ./spec.nix { inherit pkgs; };
  fixture = import ../tests/render.nix { inherit pkgs module; };
  name = if tagged then "tdfa" else "decision-contract";
  modules = if tagged then [
    "TDFA.Machine" "TDFA.Certificate" "TDFA.Dispatch"
    "TDFA.Fragment" "TDFA.Thompson" "TDFA.Predicate" "TDFA.Wiring" "TDFA.Batch" "TDFA.Repeat"
    "TDFA.Ordered" "TDFA.Language" "TDFA.Recognize" "TDFA.Search" "TDFA.Symbolic" "TDFA.Bank" "TDFA.Selection"
    "TDFA.Tracking" "TDFA.Materialize" "TDFA.Pairing" "TDFA.Stack" "TDFA.Anchor" "TDFA.Inspect" "TDFA.Layout"
  ] else [
    "Contract.Input" "Contract.Rust" "Contract.Link" "Contract.Budget" "Contract.Compiler" "Contract.Metadata" "Contract.Predicate"
    "Contract.Literal" "Contract.Parse" "Contract.SiteText" "Contract.TransformText" "Contract.Template" "Contract.Pattern" "Contract.Framework"
  ];
  audit = if tagged then ./TDFA/Audit.lean else ./Contract/Audit.lean;
in
pkgs.runCommand "gate-${name}-study" {
  nativeBuildInputs = [ pkgs.lean4 ];
} ''
  export LEAN_PATH=.:${base}
  mkdir Spec Proof Contract TDFA
  cp ${./Spec}/*.lean Spec/
  cp ${base}/Spec/*.olean Spec/
  cp ${./Proof}/*.lean Proof/
  ${if tagged then ''
    cp ${./TDFA/Machine.lean} TDFA/Machine.lean
    cp ${./TDFA/Certificate.lean} TDFA/Certificate.lean
    cp ${./TDFA/Dispatch.lean} TDFA/Dispatch.lean
    cp ${./TDFA/Ordered.lean} TDFA/Ordered.lean
    cp ${./TDFA/Search.lean} TDFA/Search.lean
    cp ${./TDFA/Language.lean} TDFA/Language.lean
    cp ${./TDFA/Recognize.lean} TDFA/Recognize.lean
    cp ${./TDFA/Symbolic.lean} TDFA/Symbolic.lean
    cp ${./TDFA/Bank.lean} TDFA/Bank.lean
    cp ${./TDFA/Selection.lean} TDFA/Selection.lean
    cp ${./TDFA/Tracking.lean} TDFA/Tracking.lean
    cp ${./TDFA/Materialize.lean} TDFA/Materialize.lean
    cp ${./TDFA/Pairing.lean} TDFA/Pairing.lean
    cp ${./TDFA/Stack.lean} TDFA/Stack.lean
    cp ${./TDFA/Fragment.lean} TDFA/Fragment.lean
    cp ${./TDFA/Thompson.lean} TDFA/Thompson.lean
    cp ${./TDFA/Predicate.lean} TDFA/Predicate.lean
    cp ${./TDFA/Wiring.lean} TDFA/Wiring.lean
    cp ${./TDFA/Batch.lean} TDFA/Batch.lean
    cp ${./TDFA/Repeat.lean} TDFA/Repeat.lean
    cp ${./TDFA/Anchor.lean} TDFA/Anchor.lean
    cp ${./TDFA/Inspect.lean} TDFA/Inspect.lean
    cp ${./TDFA/Layout.lean} TDFA/Layout.lean
  '' else ''
    cp ${./Contract}/*.lean Contract/
  ''}
  modules=(Spec.Path Spec.Captures Spec.Routing Spec.Dispatch Spec.Transform
           Proof.Composition Proof.Native ${builtins.concatStringsSep " " modules})
  for name in "''${modules[@]}"; do
    path=$(echo "$name" | tr . /)
    lean -DwarningAsError=true -o "$path.olean" "$path.lean"
  done
  lean -DwarningAsError=true ${audit} > audit
  cat audit
  test -s audit
  if grep -Ev 'depends on axioms: \[(propext|Quot.sound|Classical.choice)(, (propext|Quot.sound|Classical.choice))*\]$|does not depend on any axioms$' audit; then
    exit 1
  fi
  leanchecker -v "''${modules[@]}"
  ${pkgs.lib.optionalString (!tagged) ''
    lean -DwarningAsError=true --run Contract/SiteCheck.lean ${fixture.passthru.rewriteSource} | grep -qx 'accepted hosts=1 policies=2 providers=1 rewrites=1'
    lean -DwarningAsError=true --run Contract/TransformFixtureCheck.lean ${fixture.passthru.rewriteSource} \
      ${toString fixture.passthru.rewriteFixture.hostIndex} \
      ${toString fixture.passthru.rewriteFixture.routeIndex} \
      ${toString fixture.passthru.rewriteFixture.poolIndex} \
      ${toString fixture.passthru.rewriteFixture.credentialIndex} | grep -q '^accepted mixed-template row '
  ''}
  mkdir -p "$out/Spec" "$out/TDFA"
  cp audit "$out/"
  cp Spec/Path.olean "$out/Spec/"
  ${pkgs.lib.optionalString tagged ''cp TDFA/*.olean "$out/TDFA/"''}
''
