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
        in
        {
          gate = pkgs.callPackage ./nix/package.nix { gateCrane = crane.mkLib pkgs; };
          options = import ./nix/options.nix {
            inherit pkgs;
            module = self.nixosModules.gate;
          };
          benchmark-driver = (import ./tests/benchmark.nix {
            inherit pkgs;
            module = self.nixosModules.gate;
          }).driver;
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
          touch "$out"
        '';
        fmt = craneLib.cargoFmt { inherit (package) src; };
        clippy = craneLib.cargoClippy {
          inherit (package) src cargoArtifacts;
          inherit (package.checkInputs) nativeBuildInputs buildInputs;
          cargoClippyExtraArgs = "--workspace --all-targets -- -D clippy::all";
        };
        inherit (self.packages.${system}) gate;
        render = import ./tests/render.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        build-failure = import ./tests/build-failure.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
        login = import ./tests/login.nix {
          pkgs = nixpkgs.legacyPackages.${system};
          module = self.nixosModules.gate;
        };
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
