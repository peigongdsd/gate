{ pkgs, module }:
# A host whose routes cannot compile must fail the configured build with an
# explanation instead of falling back to a slower matcher.
let
  inherit (pkgs) lib;
  configured =
    host:
    (pkgs.nixos {
      imports = [ module ];
      boot.isContainer = true;
      system.stateVersion = lib.trivial.release;
      services.gate = {
        enable = true;
        listeners.test = {
          addresses = [ "127.0.0.1" ];
          port = 8099;
          protocol = "http";
        };
        virtualHosts."words.test" = {
          publicOrigin = "http://words.test:8099";
          listeners = [ "test" ];
          access = "public";
        } // host;
      };
    }).config.system.build.gate;
  wordBoundary = pkgs.testers.testBuildFailure (configured {
    patterns = [
      {
        regex = "^/word\\b";
        returnStatus = 204;
      }
    ];
  });
in
pkgs.runCommand "gate-build-failure" { } ''
  log=${wordBoundary}/testBuildFailure.log
  grep -F 'Gate cannot compile the routes of virtual host "words.test"' "$log"
  grep -F 'word boundary' "$log"
  grep -F '^/word(?:[^A-Za-z0-9_]|$)' "$log"
  touch "$out"
''
