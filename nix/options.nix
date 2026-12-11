{ pkgs, module }:
let
  system = pkgs.nixos { imports = [ module ]; };
  reference = pkgs.nixosOptionsDoc {
    options.services.gate = system.options.services.gate;
    # Keep machine-specific store paths out of the published reference.
    transformOptions = option: option // { declarations = [ ]; };
  };
in
pkgs.runCommand "gate-options.md" { } ''
  echo '# Gate module options' > "$out"
  echo >> "$out"
  echo 'Generated from [the NixOS module](../nix/module.nix). See the [quick start](../README.md#quick-start) for a complete site.' >> "$out"
  echo >> "$out"
  # Collapse extra blank lines between paragraphs in the CommonMark output.
  awk 'NF { if (blank && printed) print ""; print; printed=1; blank=0; next } { blank=1 }' \
    ${reference.optionsCommonMark} >> "$out"
''
