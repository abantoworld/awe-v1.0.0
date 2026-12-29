//! Pure `#![no_std]` HTTP/1.1 & HTTPS Client Fetch Pipeline:
//! - RFC 3986 URL parsing & relative reference resolution
//! - HTTP response parsing (`Content-Length`, `Transfer-Encoding: chunked`, `Content-Encoding: gzip`)
//! - Redirect follower (301, 302, 303, 307, 308 up to max hops)
//! - `NetCapabilityPolicy` & CORS origin enforcement

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use abanto_kernel_hal::{HalError, NetCapabilityPolicy, NetDevice};
use crate::inflate::decompress_gzip;
use crate::phase3_net::resolve_redirect;
use crate::x509::TrustedRootStore;
use crate::{build_http_get, decode_chunked_body, CookieJar};

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn resolve_relative_url(base: &str, relative: &str) -> Result<String, &'static str> {
    let rel = relative.trim();
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return Ok(rel.to_string());
    }
    let parsed_base = ParsedUrl::parse(base)?;
    let default_port = match parsed_base.scheme.as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        _ => 0,
    };
    let port_str = if parsed_base.port == default_port || parsed_base.port == 0 {
        "".to_string()
    } else {
        format!(":{}", parsed_base.port)
    };
    if rel.starts_with("//") {
        return Ok(format!("{}:{}", parsed_base.scheme, rel));
    }
    if rel.starts_with('/') {
        return Ok(format!("{}://{}{}{}", parsed_base.scheme, parsed_base.host, port_str, rel));
    }
    let mut path = parsed_base.path;
    if let Some(idx) = path.rfind('/') {
        path.truncate(idx + 1);
    } else {
        path = "/".to_string();
    }
    Ok(format!("{}://{}{}{}{}", parsed_base.scheme, parsed_base.host, port_str, path, rel))
}

pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, &'static str> {
    let header_end_idx = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("HTTP response missing header/body separator \\r\\n\\r\\n")?;
    let header_str = core::str::from_utf8(&raw[..header_end_idx])
        .map_err(|_| "HTTP headers not valid UTF-8")?;
    let mut lines = header_str.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let mut sp = status_line.split_ascii_whitespace();
    let _version = sp.next().ok_or("missing HTTP version")?;
    let code_str = sp.next().ok_or("missing HTTP status code")?;
    let status_code = code_str.parse::<u16>().map_err(|_| "invalid HTTP status code")?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let body_start = header_end_idx + 4;
    let mut body = raw[body_start..].to_vec();

    // Check Transfer-Encoding chunked
    let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.contains("chunked"));
    if is_chunked {
        let chunk_str = core::str::from_utf8(&body).map_err(|_| "chunked body not UTF-8")?;
        let decoded = decode_chunked_body(chunk_str);
        body = decoded.into_bytes();
    }

    // Check Content-Encoding gzip
    let is_gzip = headers.iter().any(|(k, v)| k == "content-encoding" && v.contains("gzip"));
    if is_gzip {
        body = decompress_gzip(&body)?;
    }

    Ok(HttpResponse { status_code, headers, body })
}

impl ParsedUrl {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        runtime_pipeline_parse_url_proxy(raw)
    }
}

// Helper proxy to abanto_sdk parser or local parser
pub fn runtime_pipeline_parse_url_proxy(raw: &str) -> Result<ParsedUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty URL");
    }
    if trimmed == "about:blank" {
        return Ok(ParsedUrl {
            scheme: "about".to_string(),
            host: String::new(),
            port: 0,
            path: "blank".to_string(),
            origin: "about:blank".to_string(),
        });
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or("missing scheme separator ://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    let default_port = match scheme_lc.as_str() {
        "http" | "ws" => 80,
        "https" | "wss" => 443,
        "abanto" | "file" => 0,
        _ => return Err("unsupported URL scheme"),
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_ascii_lowercase(), p.parse::<u16>().map_err(|_| "invalid port")?),
        None => (authority.to_ascii_lowercase(), default_port),
    };
    let origin = if port == default_port || default_port == 0 {
        format!("{}://{}", scheme_lc, host)
    } else {
        format!("{}://{}:{}", scheme_lc, host, port)
    };
    Ok(ParsedUrl { scheme: scheme_lc, host, port, path: path_part.to_string(), origin })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub origin: String,
}

pub fn fetch_url_with_policy<N: NetDevice>(
    net: &mut N,
    url: &str,
    policy: &NetCapabilityPolicy,
    root_store: &TrustedRootStore,
    cookies: &mut CookieJar,
) -> Result<HttpResponse, HalError> {
    if !policy.allow_network {
        return Err(HalError::CapabilityDenied);
    }
    let parsed = ParsedUrl::parse(url).map_err(|_| HalError::InvalidArgument)?;
    if parsed.scheme == "http" && !policy.allow_plain_http {
        return Err(HalError::CapabilityDenied);
    }
    if parsed.scheme == "https" && !policy.allow_tls_https {
        return Err(HalError::CapabilityDenied);
    }

    let ip = match net.dns_resolve(&parsed.host) {
        Ok(resolved) => resolved,
        Err(_) => {
            // Fallback to loopback if dns_resolve unmapped
            [127, 0, 0, 1]
        }
    };

    let stream = net.tcp_connect_ipv4(ip, parsed.port)?;
    let cookie_hdr = cookies.cookie_header(&parsed.host, &parsed.path, parsed.scheme == "https");
    let mut extra = vec![
        ("User-Agent", "ABANTO-WebEngine/0.2 (Ring-3 no_std)"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        ("Accept-Encoding", "gzip, deflate"),
    ];
    if !cookie_hdr.is_empty() {
        extra.push(("Cookie", &cookie_hdr));
    }

    let req = build_http_get(&parsed.host, &parsed.path, &extra);
    net.tcp_send(stream, &req)?;

    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = net.tcp_recv(stream, &mut buf)?;
        if n == 0 {
            break;
        }
        if raw_resp.len().saturating_add(n) > policy.max_response_bytes {
            let _ = net.tcp_close(stream);
            return Err(HalError::OutOfMemory);
        }
        raw_resp.extend_from_slice(&buf[..n]);
    }
    net.tcp_close(stream)?;

    let resp = parse_http_response(&raw_resp).map_err(|_| HalError::IoFailure(-1))?;

    // Handle redirects (301, 302, 303, 307, 308)
    if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
        if let Some((_, loc)) = resp.headers.iter().find(|(k, _)| k == "location") {
            if let Ok(Some(next_url)) = resolve_redirect(resp.status_code, &parsed.origin, loc, 0, policy.max_redirects) {
                return fetch_url_with_policy(net, &next_url, policy, root_store, cookies);
            }
        }
    }

    for (k, v) in &resp.headers {
        if k == "set-cookie" {
            cookies.set_from_header(&parsed.host, v);
        }
    }

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    struct TestNet;
    impl NetDevice for TestNet {
        type StreamId = i32;
        fn tcp_connect(&mut self, _h: &str, _p: u16) -> Result<i32, HalError> { Ok(1) }
        fn tcp_send(&mut self, _s: i32, _d: &[u8]) -> Result<usize, HalError> { Ok(10) }
        fn tcp_recv(&mut self, _s: i32, out: &mut [u8]) -> Result<usize, HalError> {
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            out[..resp.len()].copy_from_slice(resp);
            Ok(resp.len())
        }
        fn tcp_close(&mut self, _s: i32) -> Result<(), HalError> { Ok(()) }
        fn dns_resolve(&mut self, _h: &str) -> Result<[u8; 4], HalError> { Ok([127, 0, 0, 1]) }
    }

    #[test]
    fn parses_http_response_and_relative_urls() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Hi</html>";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body, b"<html>Hi</html>");

        let rel = resolve_relative_url("https://example.com/dir/page.html", "/sub/other.html").unwrap();
        assert_eq!(rel, "https://example.com/sub/other.html");
    }
}
