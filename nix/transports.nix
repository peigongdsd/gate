# Resolve once. Only valid bindings reach firewall generation, conflict checks
# and the Rust renderer. A missing provider must never become an unscoped bind.
{
  lib,
  config,
  cfg,
  rule,
}:
let
  reserved = [
    "ip"
    "tailscale"
    "nebula"
    "yggdrasil"
  ];
  validDevice =
    name:
    builtins.isString name
    && builtins.match "[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}" name != null
    && name != "default"; # reserved by networking.firewall.allInterfaces
  validIPv4 =
    addr:
    let
      octets = lib.splitString "." addr;
    in
    builtins.length octets == 4
    && builtins.all (o: builtins.match "0|[1-9][0-9]{0,2}" o != null && lib.toInt o <= 255) octets;
  # Normalize mixed IPv6 notation as well, so equivalent spellings collide.
  normalize =
    addr:
    let
      mixed = builtins.match "(.*:)([0-9.]+)" addr;
      dotted = builtins.elemAt mixed 1;
      octets = map lib.toInt (lib.splitString "." dotted);
      word = i: lib.toHexString (256 * builtins.elemAt octets i + builtins.elemAt octets (i + 1));
      ipv6 =
        if mixed == null || !lib.hasInfix "." addr then
          addr
        else if validIPv4 dotted then
          builtins.head mixed + word 0 + ":" + word 2
        else
          "";
      parsed = builtins.tryEval (lib.network.ipv6.fromString ipv6).address;
    in
    if validIPv4 addr then
      addr
    else if builtins.match "([0-9a-fA-F]{0,4}:)+[0-9a-fA-F]{0,4}" ipv6 != null && parsed.success then
      parsed.value
    else
      null;
  validate =
    binding:
    let
      inherit (binding) interfaces addresses;
      normalized = map normalize addresses;
    in
    if !(builtins.all validDevice interfaces) || interfaces != lib.unique interfaces then
      { error = "interfaces must contain distinct, valid Linux device names of at most 15 bytes"; }
    else if
      addresses == [ ] || builtins.elem null normalized || normalized != lib.unique normalized
    then
      {
        error = "addresses must contain one or more distinct IPv4 or IPv6 addresses without brackets or prefixes";
      }
    else
      binding // { inherit normalized; };
  device =
    name: addresses:
    validate {
      interfaces = [ name ];
      inherit addresses;
    };

  # The shortcuts and their named equivalents share the same resolved bindings.
  ts = config.services.tailscale;
  ygg = config.services.yggdrasil;
  yggName = ygg.settings.IfName or null;
  presets = {
    tailscale =
      if !ts.enable then
        { error = "transport tailscale requires services.tailscale.enable"; }
      else if
        !validDevice ts.interfaceName
        || ts.interfaceName == "userspace-networking"
        || builtins.any (
          f: builtins.match "([[:space:]]*|.*[[:space:]])--?tun([=[:space:]].*)?" f != null
        ) ts.extraDaemonFlags
      then
        {
          error = "transport tailscale requires a single kernel services.tailscale.interfaceName and no --tun override in services.tailscale.extraDaemonFlags";
        }
      else
        device ts.interfaceName [
          "0.0.0.0"
          "::"
        ];

    yggdrasil =
      if !ygg.enable then
        { error = "transport yggdrasil requires services.yggdrasil.enable"; }
      else if
        !validDevice yggName
        || builtins.elem yggName [
          "none"
          "auto"
        ]
      then
        { error = "transport yggdrasil requires a fixed services.yggdrasil.settings.IfName such as ygg0"; }
      else
        device yggName [ "::" ];
  };

  nebula =
    network: addresses:
    let
      net = config.services.nebula.networks.${network} or null;
      path = "services.nebula.networks.${network}";
      tun = net.settings.tun or { };
      name = tun.dev or net.tun.device;
    in
    if network == null || network == "" then
      { error = "network must name an enabled services.nebula.networks entry"; }
    else if net == null || !net.enable then
      { error = "requires ${path}.enable"; }
    else if !builtins.isAttrs tun || (tun.disabled or net.tun.disable) != false then
      { error = "requires an enabled TUN. Check ${path}.tun.disable and ${path}.settings.tun.disabled"; }
    else if !validDevice name then
      { error = "requires a fixed device. Check ${path}.tun.device and ${path}.settings.tun.dev"; }
    else
      device name (if addresses == [ ] then [ "0.0.0.0" ] else addresses);

  resolveTransport =
    t:
    if t.type != "nebula" && t.network != null then
      { error = "network is only valid for type nebula"; }
    else if t.type == "device" then
      if t.interfaces == [ ] then
        { error = "interfaces must name at least one Linux device"; }
      else
        validate { inherit (t) interfaces addresses; }
    else if t.interfaces != [ ] then
      { error = "type ${t.type} supplies its own interface. Omit interfaces"; }
    else if t.type == "nebula" then
      nebula t.network t.addresses
    else if t.addresses != [ ] then
      { error = "type ${t.type} supplies its own addresses. Omit addresses"; }
    else
      presets.${t.type};
  profiles = lib.mapAttrs (
    name: t:
    if builtins.elem name reserved || name == "" then
      { error = "name is empty or reserved by Gate"; }
    else
      resolveTransport t // { inherit (t) requiredForReadiness; }
  ) cfg.transports;

  resolveListener =
    _: l:
    let
      inherit (l) transport;
      profile = profiles.${transport} or null;
    in
    if transport == "ip" then
      validate l
    else if transport == "nebula" then
      { error = "use a named services.gate.transports entry with type nebula and a network"; }
    else if l.interfaces != [ ] || l.addresses != [ ] then
      { error = "transport ${transport} supplies its own binding. Omit interfaces and addresses"; }
    else if presets ? ${transport} then
      l // presets.${transport}
    else if profile == null then
      { error = "transport ${transport} is unknown. Define services.gate.transports.${transport}"; }
    else if profile ? error then
      null # Report the invalid transport once, regardless of how many listeners use it.
    else if l.requiredForReadiness then
      { error = "set requiredForReadiness on services.gate.transports.${transport}"; }
    else
      l // profile;

  resolved = lib.filterAttrs (_: l: l != null) (lib.mapAttrs resolveListener cfg.listeners);
  checksFor =
    prefix: attrs:
    lib.mapAttrsToList (
      name: value: rule (!(value ? error)) "${prefix}.${name} ${value.error or ""}"
    ) attrs;
in
{
  listeners = lib.filterAttrs (_: value: !(value ? error)) resolved;
  checks = checksFor "transports" profiles ++ checksFor "listeners" resolved;
}
