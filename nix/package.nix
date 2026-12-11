{
  lib,
  rustPlatform,
  pkg-config,
  cmake,
  perl,
  zstd,
  gateCrane,
  site ? null,
}:
let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../build.rs
      ../gate-codegen
      ../src
    ];
  };
  common = {
    inherit src;
    pname = "gate";
    version = "0.1.0";
    CARGO_PROFILE = "release";
    nativeBuildInputs = [
      pkg-config
      cmake
      perl
    ];
    buildInputs = [
      zstd
    ];
    strictDeps = true;
  };
in
gateCrane.buildPackage (
  common
  // {
    cargoArtifacts = gateCrane.buildDepsOnly common;
    passthru.checkInputs = { inherit (common) nativeBuildInputs buildInputs; };
    cargoTestExtraArgs = "--workspace";
    postPatch = lib.optionalString (site != null) "cp ${site} src/site.rs";
    meta.mainProgram = "gate";
    meta.license = lib.licenses.gpl3Only;
    meta.platforms = lib.platforms.linux;
  }
)
