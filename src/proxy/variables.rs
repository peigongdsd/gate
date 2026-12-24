//! Immutable snapshot and exhaustive resolver for typed request variables.
//!
//! Resolution only reads the declared variables of a template. Runtime bytes
//! are always appended as data and never parsed as expressions.

use crate::model::{Segment, Variable};
use http::{uri::Authority, Version};
use std::{fmt, net::SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveError {
    BadRequest,
    TooLarge,
    TargetTooLong,
    Unavailable,
}

impl ResolveError {
    pub(crate) fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::TooLarge => 431,
            Self::TargetTooLong => 414,
            Self::Unavailable => 500,
        }
    }
}

/// Sink receiving resolved template bytes while enforcing its own budget.
pub(crate) trait TemplateSink {
    fn push(&mut self, bytes: &[u8]) -> Result<(), ResolveError>;
}

struct SmallBuf {
    buf: [u8; 48],
    len: usize,
}

impl SmallBuf {
    fn new() -> Self {
        Self {
            buf: [0; 48],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for SmallBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub(crate) struct Snapshot<'a> {
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) method: &'a str,
    pub(crate) scheme: &'static str,
    pub(crate) authority: &'a Authority,
    pub(crate) port: u16,
    pub(crate) version: Option<&'static str>,
    pub(crate) path: &'a str,
    pub(crate) host_name: &'static str,
    pub(crate) host_origin: &'static str,
    pub(crate) listener_name: &'static str,
}

pub(crate) fn version_label(version: Version) -> Option<&'static str> {
    if version == Version::HTTP_09 {
        Some("HTTP/0.9")
    } else if version == Version::HTTP_10 {
        Some("HTTP/1.0")
    } else if version == Version::HTTP_11 {
        Some("HTTP/1.1")
    } else if version == Version::HTTP_2 {
        Some("HTTP/2")
    } else if version == Version::HTTP_3 {
        Some("HTTP/3")
    } else {
        None
    }
}

fn push_decimal(sink: &mut impl TemplateSink, mut value: u32) -> Result<(), ResolveError> {
    let mut digits = [0u8; 10];
    let mut index = digits.len();
    loop {
        index -= 1;
        digits[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    sink.push(&digits[index..])
}

impl Snapshot<'_> {
    fn append_ip(&self, sink: &mut impl TemplateSink) -> Result<(), ResolveError> {
        let peer = self.peer.ok_or(ResolveError::Unavailable)?;
        let mut buf = SmallBuf::new();
        fmt::write(&mut buf, format_args!("{}", peer.ip()))
            .map_err(|_| ResolveError::Unavailable)?;
        sink.push(buf.as_bytes())
    }

    fn append_port(&self, sink: &mut impl TemplateSink) -> Result<(), ResolveError> {
        let peer = self.peer.ok_or(ResolveError::Unavailable)?;
        push_decimal(sink, u32::from(peer.port()))
    }

    fn append_variable(
        &self,
        variable: Variable,
        sink: &mut impl TemplateSink,
    ) -> Result<(), ResolveError> {
        match variable {
            Variable::ClientIp | Variable::PeerIp => self.append_ip(sink)?,
            Variable::ClientPort | Variable::PeerPort => self.append_port(sink)?,
            Variable::RequestMethod => sink.push(self.method.as_bytes())?,
            Variable::RequestScheme => sink.push(self.scheme.as_bytes())?,
            Variable::RequestHost => {
                let host = self.authority.host();
                let host = host
                    .strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(host);
                sink.push(host.as_bytes())?;
            }
            Variable::RequestAuthority => sink.push(self.authority.as_str().as_bytes())?,
            Variable::RequestPort => push_decimal(sink, u32::from(self.port))?,
            Variable::RequestVersion => {
                let version = self.version.ok_or(ResolveError::Unavailable)?;
                sink.push(version.as_bytes())?;
            }
            Variable::RequestPath => sink.push(self.path.as_bytes())?,
            Variable::HostName => sink.push(self.host_name.as_bytes())?,
            Variable::HostPublicOrigin => sink.push(self.host_origin.as_bytes())?,
            Variable::ListenerName => sink.push(self.listener_name.as_bytes())?,
        }
        Ok(())
    }
}

pub(crate) fn append_template(
    template: &[Segment],
    snapshot: &Snapshot<'_>,
    sink: &mut impl TemplateSink,
) -> Result<(), ResolveError> {
    for segment in template {
        match segment {
            Segment::Literal(value) => sink.push(value.as_bytes())?,
            Segment::Variable(variable) => snapshot.append_variable(*variable, sink)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn snapshot<'a>(
        peer: Option<SocketAddr>,
        authority: &'a Authority,
        version: Option<&'static str>,
        path: &'a str,
    ) -> Snapshot<'a> {
        Snapshot {
            peer,
            method: "PATCH",
            scheme: "https",
            authority,
            port: 8443,
            version,
            path,
            host_name: "app.example.test",
            host_origin: "https://app.example.test:8443",
            listener_name: "edge",
        }
    }

    struct VecSink(Vec<u8>);

    impl TemplateSink for VecSink {
        fn push(&mut self, bytes: &[u8]) -> Result<(), ResolveError> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn resolve_template(
        template: &[Segment],
        snapshot: &Snapshot<'_>,
    ) -> Result<Vec<u8>, ResolveError> {
        let mut sink = VecSink(Vec::new());
        append_template(template, snapshot, &mut sink)?;
        Ok(sink.0)
    }

    #[test]
    fn resolves_all_fourteen_names_and_keeps_literals_as_data() {
        let authority: Authority = "app.example.test:8443".parse().unwrap();
        let snap = snapshot(
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                51234,
            )),
            &authority,
            Some("HTTP/2"),
            "/caf%C3%A9/x",
        );
        let cases: &[(Variable, &str)] = &[
            (Variable::ClientIp, "2001:db8::1"),
            (Variable::ClientPort, "51234"),
            (Variable::PeerIp, "2001:db8::1"),
            (Variable::PeerPort, "51234"),
            (Variable::RequestMethod, "PATCH"),
            (Variable::RequestScheme, "https"),
            (Variable::RequestHost, "app.example.test"),
            (Variable::RequestAuthority, "app.example.test:8443"),
            (Variable::RequestPort, "8443"),
            (Variable::RequestVersion, "HTTP/2"),
            (Variable::RequestPath, "/caf%C3%A9/x"),
            (Variable::HostName, "app.example.test"),
            (Variable::HostPublicOrigin, "https://app.example.test:8443"),
            (Variable::ListenerName, "edge"),
        ];
        for &(variable, expected) in cases {
            let value = resolve_template(&[Segment::Variable(variable)], &snap).unwrap();
            assert_eq!(value, expected.as_bytes(), "{variable:?}");
        }

        let template = [
            Segment::Literal("?"),
            Segment::Variable(Variable::ClientIp),
            Segment::Literal("&literal=$CLIENT_IP"),
            Segment::Variable(Variable::RequestScheme),
            Segment::Literal("://"),
            Segment::Variable(Variable::RequestAuthority),
            Segment::Variable(Variable::RequestPath),
        ];
        assert_eq!(
            resolve_template(&template, &snap).unwrap(),
            b"?2001:db8::1&literal=$CLIENT_IPhttps://app.example.test:8443/caf%C3%A9/x"
        );
    }

    #[test]
    fn formats_ipv4_and_ipv6_without_brackets_and_strips_authority_brackets() {
        let authority: Authority = "[2001:db8::1]:9443".parse().unwrap();
        let snap = snapshot(
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80)),
            &authority,
            Some("HTTP/3"),
            "/",
        );
        assert_eq!(
            resolve_template(&[Segment::Variable(Variable::ClientIp)], &snap).unwrap(),
            b"192.0.2.1"
        );
        assert_eq!(
            resolve_template(&[Segment::Variable(Variable::RequestHost)], &snap).unwrap(),
            b"2001:db8::1"
        );
        assert_eq!(
            resolve_template(&[Segment::Variable(Variable::RequestAuthority)], &snap).unwrap(),
            b"[2001:db8::1]:9443"
        );
    }

    #[test]
    fn absent_transport_metadata_is_unavailable_not_empty() {
        let authority: Authority = "app.example.test".parse().unwrap();
        let snap = snapshot(None, &authority, None, "/");
        for variable in [
            Variable::ClientIp,
            Variable::ClientPort,
            Variable::PeerIp,
            Variable::PeerPort,
            Variable::RequestVersion,
        ] {
            assert_eq!(
                resolve_template(&[Segment::Variable(variable)], &snap),
                Err(ResolveError::Unavailable),
                "{variable:?}"
            );
        }
        assert_eq!(
            resolve_template(&[Segment::Literal("static")], &snap).unwrap(),
            b"static"
        );
    }
}
