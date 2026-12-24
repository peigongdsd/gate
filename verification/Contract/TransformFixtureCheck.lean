import Contract.TransformText

/-!
# Differential Checker for Generated Rewrite Rows

Reads a real `nix/render.nix`-rendered `site.rs` fixture through
`TransformText.read` and asserts the decoded symbolic constructors and
segment order for the mixed-template route.
-/

open GateStudy.Spec.Transform
open GateStudy.Contract.TransformText

private def natArg (name value : String) : IO Nat :=
  match value.toNat? with
  | some n => pure n
  | none => throw (IO.userError s!"invalid {name}: {value}")

def main (args : List String) : IO Unit := do
  match args with
  | [sitePath, hostArg, routeArg, poolArg, credentialArg] =>
    let hostIndex ← natArg "host index" hostArg
    let routeIndex ← natArg "route index" routeArg
    let poolIndex ← natArg "pool index" poolArg
    let credentialIndex ← natArg "credential index" credentialArg
    let bytes ← IO.FS.readBinFile sitePath
    let some rows := GateStudy.Contract.TransformText.read bytes
      | throw (IO.userError s!"TransformText.read failed on {sitePath}")
    let some hostRow := rows[hostIndex]?
      | throw (IO.userError s!"missing host row {hostIndex}")
    let some cell := hostRow[routeIndex]?
      | throw (IO.userError s!"missing route row {hostIndex}/{routeIndex}")
    let some route := cell
      | throw (IO.userError s!"route {hostIndex}/{routeIndex} is not a proxy route")
    let expected : SymbolicProxyRouteSpec := {
      pool := poolIndex
      rewrite := {
        path := .preserve
        query := .edit .all
          [
            { key := "folded", value := .literal "ab" },
            { key := "format", value := .literal "json" },
            { key := "joined", value := .template [
                .var .requestScheme,
                .literal "://",
                .var .requestHost
              ] },
            { key := "literal", value := .literal "keep-$CLIENT_IP" },
            { key := "mixed", value := .template [ .var .requestPath ] },
            { key := "source", value := .template [ .var .clientIp ] }
          ]
          "folded&format&joined&literal&mixed&source"
        headers := {
          remove := []
          set := [
            { name := "X-API-Key", value := .credential credentialIndex "" },
            { name := "X-Client-IP", value := .template [ .var .clientIp ] },
            { name := "X-Folded", value := .literal "ab" },
            { name := "X-Mixed", value := .template [ .var .clientIp ] },
            { name := "X-Original-Host", value := .template [ .var .requestHost ] },
            { name := "X-Original-URL", value := .template [
                .var .requestScheme,
                .literal "://",
                .var .requestAuthority,
                .var .requestPath
              ] }
          ]
          origin := none
        }
      }
    }
    unless route == expected do
      throw (IO.userError "decoded mixed-template row mismatch")
    IO.println s!"accepted mixed-template row host={hostIndex} route={routeIndex}"
  | _ =>
    throw (IO.userError
      "usage: TransformFixtureCheck <site.rs> <host> <route> <pool> <credential>")
