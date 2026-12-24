{
  description = "Gate, a compiled Pingora reverse proxy for NixOS";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/f13cc2263db2091fb4650f8029eb334455cbde33";
  inputs.crane.url = "github:ipetkov/crane";
  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      each = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      nixosModules.gate = { pkgs, ... }: {
        imports = [ ./nix/module.nix ];
        _module.args.gateCrane = crane.mkLib pkgs;
      };
      nixosModules.default = self.nixosModules.gate;
      packages = each (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          docs = import ./nix/options.nix {
            inherit pkgs;
            module = self.nixosModules.gate;
          };
        in
        {
          gate = pkgs.callPackage ./nix/package.nix { gateCrane = crane.mkLib pkgs; };
          options = docs.markdown;
          options-json = docs.json;
          docs = import ./nix/manual.nix {
            inherit pkgs;
            optionsJSON = docs.json;
            revision = self.rev or "main";
          };
          benchmark-driver = (import ./tests/benchmark.nix {
            inherit pkgs;
            module = self.nixosModules.gate;
          }).driver;
          # Universal Lean proof studies outside the default flake check set.
          decision-contract = import ./verification/study.nix {
            inherit pkgs;
            module = self.nixosModules.gate;
          };
          tdfa-theory = import ./verification/study.nix { inherit pkgs; tagged = true; };
          default = self.packages.${system}.gate;
        }
      );
      devShells = each (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${system}.gate ];
            packages = with pkgs; [ cargo rustc rustfmt clippy ];
          };
        });
      checks = each (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          craneLib = crane.mkLib pkgs;
          package = self.packages.${system}.gate;
        in {
        options = pkgs.runCommand "gate-options-check" { } ''
          diff -u ${./docs/options.md} ${self.packages.${system}.options}
          # GitHub drops punctuation from these option headings.
          awk '/^## services/ { gsub(/[^a-zA-Z0-9]/, ""); print tolower($0) }' ${./docs/options.md} | sort -u > expected
          grep -oE 'options[.]md#servicesgate[a-z0-9]+' ${./docs/README.md} | cut -d'#' -f2 | sort -u > linked
          diff -u expected linked
          touch "$out"
        '';
        # Render each documented site independently, without credentials or a running backend.
        examples = pkgs.linkFarm "gate-examples" (map (example:
          let
            site = pkgs.nixos { imports = [ self.nixosModules.gate example ]; };
          in {
            name = "${baseNameOf example}.rs";
            path = site.config.system.build.gateSource;
          }
        ) [
          ./examples/localhost.nix
          ./examples/https.nix
          ./example-proxy.nix
          ./examples/tailscale.nix
        ]);
        fmt = craneLib.cargoFmt { inherit (package) src; };
        clippy = craneLib.cargoClippy {
          inherit (package) src cargoArtifacts;
          inherit (package.checkInputs) nativeBuildInputs buildInputs;
          cargoClippyExtraArgs = "--workspace --all-targets -- -D clippy::all";
        };
        inherit (self.packages.${system}) gate docs;
        policy = import ./tests/policy.nix { inherit pkgs; module = self.nixosModules.gate; };
        spec = import ./verification/spec.nix { inherit pkgs; };
        policy-proof = import ./verification {
          inherit pkgs;
          inherit (self.checks.${system}) spec;
          comparison = self.checks.${system}.policy;
        };
        assets = import ./tests/assets.nix { inherit pkgs; };
        claims-example = (pkgs.nixos {
          imports = [ self.nixosModules.gate ./tests/claims-example.nix ];
        }).config.system.build.gateSource;
        render = import ./tests/render.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        build-failure = import ./tests/build-failure.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        keycloak = import ./tests/keycloak.nix {
          inherit pkgs;
          module = self.nixosModules.gate;
        };
        kanidm = import ./tests/kanidm.nix {
          inherit pkgs;
          module = self.nixosModules.gate;
        };
        login = import ./tests/login.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        http01 = import ./tests/http01.nix { inherit pkgs; module = self.nixosModules.gate; };
        dns01 = import ./tests/dns01.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        tailscale = import ./tests/tailscale.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        service = import ./tests/service.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
      });
    };
}
