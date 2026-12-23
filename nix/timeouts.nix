{
  lib,
  cfg,
  rule,
  removedOption,
}:
let
  # Keep options readable to other Nix modules. Convert only at the Rust boundary.
  pattern = "([1-9][0-9]{0,7})([smhd])";
  duration = lib.types.strMatching pattern;
  seconds =
    value:
    let
      parts = builtins.match pattern value;
      scale = {
        s = 1;
        m = 60;
        h = 3600;
        d = 86400;
      };
    in
    toString (lib.toInt (builtins.head parts) * scale.${builtins.elemAt parts 1});

  # The defaults and named objects expose the same typed fields. Only the
  # latter inherit values, so overriding one field never replaces its siblings.
  timers =
    owner: fields: removed:
    let
      option =
        default: description:
        lib.mkOption {
          type = duration;
          inherit default;
          description = "${description} Use a positive duration such as 30s, 5m, 1h or 1d.";
        };
    in
    {
      defaults = lib.mapAttrs (_: field: option field.default field.description) fields;
      options =
        lib.mapAttrs (
          name: field:
          (option cfg.defaults.${owner}.${name} field.description)
          // {
            defaultText = lib.literalExpression "config.services.gate.defaults.${owner}.${name}";
          }
        ) fields
        // lib.mapAttrs (
          _: replacement:
          lib.mkOption {
            visible = false;
            type = removedOption;
            description = "Removed. Use ${replacement} instead.";
          }
        ) removed;
      checks =
        name: object:
        lib.mapAttrsToList (
          old: replacement:
          let
            path = lib.showOption [
              "${owner}s"
              name
            ];
          in
          rule (!object.${old})
            ''${path} option ${old} was removed. Use ${path}.${replacement} with a duration, for example ${replacement} = "${fields.${replacement}.default}";''
        ) removed;
    };
in
{
  inherit duration seconds;
  listener =
    timers "listener"
      {
        http1IdleTimeout = {
          default = "1m";
          description = "Maximum idle wait for the next request on a reusable HTTP/1.x client connection. Does not limit active responses or upgraded connections.";
        };
        http2IdleTimeout = {
          default = "1m";
          description = "Close an HTTP/2 client connection after this long with no active streams. The interval starts again when all streams finish.";
        };
      }
      {
        http2IdleTimeoutSeconds = "http2IdleTimeout";
      };
  upstream =
    timers "upstream"
      {
        connectTimeout = {
          default = "5s";
          description = "Timeout for address resolution and for each backend connection attempt.";
        };
        ioTimeout = {
          default = "1m";
          description = "Timeout for individual backend reads and writes on ordinary requests. A streaming response may run longer.";
        };
        keepaliveTimeout = {
          default = "1m";
          description = "How long to retain an unused backend connection for reuse after a request completes.";
        };
        websocketIoTimeout = {
          default = "1h";
          description = "Timeout for backend reads and writes on WebSocket requests. After a successful upgrade, the same timeout applies to client reads and writes.";
        };
      }
      {
        connectTimeoutSeconds = "connectTimeout";
        idleTimeoutSeconds = "ioTimeout";
        keepaliveTimeoutSeconds = "keepaliveTimeout";
        websocketIdleTimeoutSeconds = "websocketIoTimeout";
      };
}
