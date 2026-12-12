use crate::{model::*, routing::Routing, site::SITE};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use md5::{Digest, Md5};
use pingora::utils::tls::WrappedX509;
use pingora::{http::ResponseHeader, proxy::Session};
use regex::Captures;
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use x509_parser::prelude::{FromDer, X509Certificate};
#[derive(Debug, PartialEq, Eq)]
pub enum SignedLinkError {
    Invalid,
    Expired,
}

pub struct Rules {
    pub hostname: http::HeaderValue,
    pub external: HashMap<Text, (reqwest::Client, url::Url)>,
    pub routing: Routing,
    roots: HashMap<Text, tokio::sync::OnceCell<Arc<std::fs::File>>>,
    secrets: HashMap<Text, Vec<u8>>,
    pub cas: HashMap<Text, Arc<[WrappedX509]>>,
}
impl Rules {
    pub fn load() -> Result<Arc<Self>> {
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")?;
        let mut v = Self {
            hostname: http::HeaderValue::from_str(hostname.trim())?,
            external: Default::default(),
            routing: Routing::new()?,
            roots: Default::default(),
            secrets: Default::default(),
            cas: Default::default(),
        };
        for p in SITE.policies {
            if let AuthBackend::Forward { check, socket, .. } = p.backend {
                let url =
                    check_url(check).with_context(|| format!("forward-auth policy {}", p.name))?;
                let mut c = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .timeout(std::time::Duration::from_secs(5));
                if let Some(socket) = socket {
                    c = c.unix_socket(socket);
                }
                v.external.insert(p.name, (c.build()?, url));
            }
        }
        for pool in SITE.pools {
            if let Some(ca) = pool.ca {
                let certs = crate::tls::read_chain(ca)?
                    .into_iter()
                    .map(|cert| {
                        WrappedX509::try_new(cert.to_vec(), |der| {
                            X509Certificate::from_der(der)
                                .map(|(_, x509)| x509)
                                .map_err(|_| anyhow::anyhow!("invalid upstream CA certificate"))
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                v.cas.insert(pool.name, certs.into());
            }
        }
        for h in SITE.hosts {
            for r in h.routes {
                if let Action::File(file) = &r.action {
                    v.roots.entry(file.root).or_default();
                }
                if let Some(name) = r.signed.filter(|name| !v.secrets.contains_key(name)) {
                    let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
                        .context("missing signing credential")?;
                    let secret =
                        std::fs::read_to_string(PathBuf::from(dir).join(format!("signed-{name}")))?;
                    let key = if r.nginx_key {
                        nginx_key(&secret)?
                    } else {
                        secret.trim_end()
                    };
                    ensure!(!key.is_empty(), "empty signing credential");
                    v.secrets.insert(name, key.as_bytes().to_vec());
                }
            }
        }
        Ok(Arc::new(v))
    }
    pub fn signed(&self, r: &Route, path: &str, query: &str) -> Result<(), SignedLinkError> {
        let Some(name) = r.signed else { return Ok(()) };
        let Some(exp) = crate::proxy::param(query, "expires") else {
            return Err(SignedLinkError::Invalid);
        };
        let Ok(until) = exp.parse::<u64>() else {
            return Err(SignedLinkError::Invalid);
        };
        let Some(sig) =
            crate::proxy::param(query, "md5").and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        else {
            return Err(SignedLinkError::Invalid);
        };
        let mut digest = Md5::new();
        digest.update(exp.as_bytes());
        digest.update(percent_encoding::percent_decode_str(path).collect::<Vec<_>>());
        digest.update(&self.secrets[name]);
        if !bool::from(digest.finalize().as_slice().ct_eq(&sig)) {
            return Err(SignedLinkError::Invalid);
        }
        if until
            < std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        {
            Err(SignedLinkError::Expired)
        } else {
            Ok(())
        }
    }
}
pub fn expand(template: &str, caps: &Option<Captures<'_>>, path: &str) -> String {
    let mut result = String::new();
    if let Some(c) = caps {
        c.expand(template, &mut result)
    } else {
        result = template.to_owned()
    }
    result.replace("{path}", path)
}
impl Rules {
    pub async fn file(
        &self,
        s: &mut Session,
        file: &FileAction,
        response_headers: &[(Text, Text)],
        relative: String,
    ) -> pingora::Result<bool> {
        if !matches!(s.req_header().method.as_str(), "HEAD" | "GET") {
            return crate::proxy::reply(s, 405, &[("allow", "GET, HEAD")], "").await;
        }
        let name =
            percent_encoding::percent_decode_str(relative.trim_start_matches('/')).decode_utf8();
        let Ok(name) = name else {
            return crate::proxy::reply(s, 400, &[], "").await;
        };
        let name = name.into_owned();
        // Open on first use so a late mount can recover from an initial miss.
        let dir = self.roots[file.root]
            .get_or_try_init(|| async {
                let dir = tokio::fs::File::open(file.root).await?;
                if !dir.metadata().await?.is_dir() {
                    return Err(std::io::ErrorKind::NotADirectory.into());
                }
                Ok::<_, std::io::Error>(Arc::new(dir.into_std().await))
            })
            .await;
        let Ok(dir) = dir else {
            return crate::proxy::reply(s, 404, &[], "").await;
        };
        let dir = Arc::clone(dir);
        let mime = mime_guess::from_path(&name)
            .first_or_octet_stream()
            .to_string();
        let open = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            use rustix::fs::{openat2, Mode, OFlags, ResolveFlags};
            let fd = openat2(
                dir.as_ref(),
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
            )?;
            let f = std::fs::File::from(fd);
            let meta = f.metadata()?;
            if !meta.is_file() {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            Ok((f, meta))
        })
        .await;
        let Ok(Ok((f, meta))) = open else {
            if matches!(&open, Ok(Err(err)) if err.kind() == std::io::ErrorKind::Unsupported) {
                static WARN: std::sync::Once = std::sync::Once::new();
                WARN.call_once(|| log::warn!("static files require openat2 support"));
            }
            return crate::proxy::reply(s, 404, &[], "").await;
        };
        send_file(s, f, meta, mime, file.download_name, response_headers).await
    }
}

fn strong_tag(tag: &[u8]) -> bool {
    matches!(tag, [b'"', opaque @ .., b'"'] if opaque.iter().all(|&b| b > 0x20 && b != b'"' && b != 0x7f))
}

// If-None-Match uses weak comparison and allows commas inside quoted tags.
fn matches_validator(mut field: &[u8], etag: &[u8]) -> bool {
    let tag = etag.strip_prefix(b"W/").unwrap_or(etag);
    if field.trim_ascii() == b"*" {
        return true;
    }
    while !field.is_empty() {
        field = field.trim_ascii_start();
        if let Some(rest) = field.strip_prefix(b",") {
            field = rest;
            continue;
        }
        let value = field.strip_prefix(b"W/").unwrap_or(field);
        let Some(end) = value
            .strip_prefix(b"\"")
            .and_then(|s| s.iter().position(|&c| c == b'"'))
        else {
            return false;
        };
        field = value[end + 2..].trim_ascii_start();
        if !field.is_empty() && !field.starts_with(b",") {
            return false;
        }
        if &value[..end + 2] == tag {
            return true;
        }
    }
    false
}

async fn send_file(
    s: &mut Session,
    f: std::fs::File,
    meta: std::fs::Metadata,
    mime: String,
    download_name: Option<Text>,
    response_headers: &[(Text, Text)],
) -> pingora::Result<bool> {
    let len = meta.len();
    // A replacement can keep the same size and mtime. Include the Linux
    // change timestamp and inode so a resumed download sees the new version.
    use std::os::unix::fs::MetadataExt;
    let etag = format!(
        "\"{:x}-{:x}-{:x}-{len:x}\"",
        meta.ino(),
        meta.ctime(),
        meta.ctime_nsec()
    );
    let mut h = ResponseHeader::build(200, None)?;
    h.insert_header("content-type", mime)?;
    h.insert_header("etag", etag)?;
    h.insert_header("accept-ranges", "bytes")?;
    for &(k, v) in response_headers {
        h.insert_header(k, v)?;
    }
    crate::proxy::advertise(s, &mut h)?;
    let req = s.req_header();
    let etag = h.headers[http::header::ETAG].as_bytes();
    if req
        .headers
        .get_all("if-none-match")
        .iter()
        .any(|field| matches_validator(field.as_bytes(), etag))
    {
        // Revalidation must carry the cache policy of the selected file.
        // Generic local replies deliberately impose no-store.
        let mut cached = ResponseHeader::build(304, None)?;
        for name in [
            "etag",
            "cache-control",
            "expires",
            "vary",
            "content-location",
            "date",
            "last-modified",
            "alt-svc",
        ] {
            if let Some(value) = h.headers.get(name) {
                cached.insert_header(name, value.clone())?;
            }
        }
        s.write_response_header(Box::new(cached), true).await?;
        return Ok(true);
    }
    // Only a single strong tag can establish continuity. Gate does not
    // generate a strong Last-Modified date, so dates get a full response.
    let mut validators = req.headers.get_all("if-range").iter();
    let resume = validators
        .next()
        .is_none_or(|v| validators.next().is_none() && strong_tag(etag) && v.as_bytes() == etag);
    let mut ranges = req.headers.get_all("range").iter();
    let range = ranges
        .next()
        .filter(|_| resume && req.method == "GET" && ranges.next().is_none())
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("bytes="))
        .filter(|raw| !raw.contains(','));
    let (start, count, status) = if let Some(raw) = range {
        let pair = raw.split_once('-').and_then(|(a, b)| {
            if a.is_empty() {
                let n = b.parse::<u64>().ok()?.min(len);
                (n > 0).then_some((len - n, n))
            } else {
                let st = a.parse::<u64>().ok()?;
                let end = if b.is_empty() {
                    len.saturating_sub(1)
                } else {
                    b.parse::<u64>().ok()?.min(len.saturating_sub(1))
                };
                (st < len && st <= end).then(|| (st, end - st + 1))
            }
        });
        let Some((st, n)) = pair else {
            return crate::proxy::reply(
                s,
                416,
                &[("content-range", &format!("bytes */{len}"))],
                "",
            )
            .await;
        };
        (st, n, 206u16)
    } else {
        (0, len, 200)
    };
    h.set_status(status)?;
    h.insert_header("content-length", count.to_string())?;
    if status == 206 {
        h.insert_header(
            "content-range",
            format!("bytes {start}-{}/{len}", start + count - 1),
        )?;
    }
    if let Some(name) = download_name.filter(|_| !h.headers.contains_key("content-disposition")) {
        let arg = crate::proxy::param(s.req_header().uri.query().unwrap_or(""), name);
        let filename = arg.as_deref().unwrap_or("").trim_start_matches('\'');
        let value = if filename.is_empty() {
            "attachment".into()
        } else {
            let encoded =
                percent_encoding::utf8_percent_encode(filename, percent_encoding::NON_ALPHANUMERIC);
            format!("attachment; filename*=UTF-8''{encoded}")
        };
        h.insert_header("content-disposition", value)?;
    }
    let empty = count == 0 || s.req_header().method == "HEAD";
    s.write_response_header(Box::new(h), empty).await?;
    if !empty {
        let mut file = tokio::fs::File::from_std(f);
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .map_err(|_| pingora::Error::new(pingora::ErrorType::InternalError))?;
        let mut reader = file.take(count);
        while reader.limit() > 0 {
            let mut chunk = bytes::BytesMut::with_capacity(reader.limit().min(64 * 1024) as usize);
            let n = reader.read_buf(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return Err(pingora::Error::new(pingora::ErrorType::ReadError));
            }
            s.write_response_body(Some(chunk.freeze()), reader.limit() == 0)
                .await?;
        }
    }
    Ok(true)
}

pub(crate) fn check_url(value: &str) -> Result<url::Url> {
    let url = url::Url::parse(value)?;
    ensure!(
        matches!(url.scheme(), "https" | "http") && url.host_str().is_some(),
        "invalid forward-auth URL"
    );
    Ok(url)
}

fn nginx_key(s: &str) -> Result<&str> {
    let v = s
        .trim()
        .strip_prefix("set")
        .filter(|v| v.starts_with(char::is_whitespace))
        .and_then(|s| s.trim_start().strip_prefix("$secure_link_secret"))
        .filter(|s| s.starts_with(char::is_whitespace))
        .and_then(|s| s.trim().strip_suffix(';'))
        .context("expected single secure_link_secret declaration")?
        .trim();
    let v = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(v);
    ensure!(
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_graphic() && !b"\\;\"'$".contains(&b)),
        "invalid signing credential syntax"
    );
    Ok(v)
}
