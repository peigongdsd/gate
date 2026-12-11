# One fetch and retry schedule per hostname. Gate can start before tailscaled
# has connected and keeps serving the last valid pair during renewal.
directory:
{ config, lib, ... }:
let
  cfg = config.services.gate;
  hosts = lib.filterAttrs (_: h: h.tls.tailscale) cfg.virtualHosts;
  perHost = f: lib.mapAttrs' (name: _: lib.nameValuePair "gate-tailscale-certs@${name}" (f name)) hosts;
in
{
  config = lib.mkIf (cfg.enable && hosts != { }) {
    services.tailscale.permitCertUid = "gate";
    systemd.services = perHost (
      name:
      let
        dir = directory name;
        cli = lib.getExe config.services.tailscale.package;
      in
      {
        description = "Fetch Gate certificate for ${name} from tailscaled";
        wantedBy = [ "multi-user.target" ];
        wants = [ "tailscaled.service" ];
        after = [ "tailscaled.service" "gate.service" ];
        startLimitIntervalSec = 0;
        serviceConfig = {
          Type = "oneshot";
          User = "gate";
          Group = "gate";
          StateDirectory = lib.removePrefix "/var/lib/" dir;
          StateDirectoryMode = "0700";
          UMask = "0077";
          ExecStart = "${cli} cert --cert-file ${dir}/fullchain.pem --key-file ${dir}/key.pem ${name}";
          # The unprivileged control socket can refresh valid pairs even if
          # another host is still pending. Gate also polls the files every minute.
          ExecStartPost = "-${config.system.build.gate}/bin/gate reload-certificates";
          Restart = "on-failure";
          RestartSec = "1min";
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          RestrictAddressFamilies = [ "AF_UNIX" ];
        };
      }
    );
    systemd.timers = perHost (_: {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = "daily";
        RandomizedDelaySec = "1h";
        Persistent = true;
      };
    });
  };
}
