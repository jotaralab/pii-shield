//! External HTTP NER sidecar client (`GLiNER`, `Presidio Analyzer`, or
//! generic JSON NER microservices).
//!
//! Uses a lightweight, bounded HTTP/1.1 client over `std::net::TcpStream` so it
//! works both synchronously (inside `pii-mcp-proxy` or `EntityRecognizer`) and
//! asynchronously via `tokio::task::spawn_blocking` (inside `pii-server`), with
//! zero extra HTTP client dependencies.

use crate::{char_span_to_byte_span, NerError, OffsetUnit};
use pii_core::{normalize_ner_label, EntityRecognizer, NerSpan};
use serde::Deserialize;
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Wire format spoken by the external NER sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpNerFormat {
    /// Generic JSON / GLiNER-compatible endpoint:
    /// Request:  `{"text": "...", "labels": [...], "threshold": 0.5}`
    /// Response: `{"entities": [{"label": "PERSON", "start": 0, "end": 4, "score": 0.95}]}`
    ///           or a bare JSON array of entity objects.
    Generic,
    /// Microsoft Presidio Analyzer `/analyze` endpoint:
    /// Request:  `{"text": "...", "language": "en", "entities": [...], "score_threshold": 0.5}`
    /// Response: `[{"entity_type": "PERSON", "start": 0, "end": 4, "score": 0.85}]`
    Presidio,
}

/// Configuration for [`HttpNerRecognizer`].
#[derive(Debug, Clone)]
pub struct HttpNerConfig {
    /// Full `http://host[:port]/path` URL of the NER sidecar endpoint.
    pub endpoint_url: String,
    /// Wire protocol format (`Generic` or `Presidio`).
    pub format: HttpNerFormat,
    /// Connect + read/write timeout.
    pub timeout: Duration,
    /// Optional `Authorization` header value (e.g. `"Bearer <token>"`).
    pub authorization: Option<String>,
    /// Minimum score sent in the request payload and enforced on response spans.
    pub min_confidence: f32,
    /// Labels requested from the NER service.
    pub labels: Vec<String>,
    /// Language code sent for Presidio requests (default `"en"`).
    pub language: String,
    /// Whether returned `start`/`end` offsets are Unicode char indices (Python/GLiNER/Presidio)
    /// or UTF-8 byte offsets.
    pub offset_unit: OffsetUnit,
}

impl HttpNerConfig {
    pub fn new(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            format: HttpNerFormat::Generic,
            timeout: Duration::from_millis(500),
            authorization: None,
            min_confidence: 0.5,
            labels: vec![
                "PERSON".into(),
                "ADDRESS".into(),
                "LOCATION".into(),
                "ORGANIZATION".into(),
                "SOCIAL_HANDLE".into(),
            ],
            language: "en".into(),
            offset_unit: OffsetUnit::CharOffsets,
        }
    }
}

/// Parsed HTTP endpoint components.
#[derive(Debug, Clone)]
struct ParsedHttpUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, NerError> {
    let trimmed = url.trim();
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        NerError::InvalidConfig(format!(
            "HTTP NER endpoint must start with 'http://' (got '{trimmed}')"
        ))
    })?;

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(NerError::InvalidConfig(
            "HTTP NER endpoint missing host".into(),
        ));
    }

    // Handle IPv6 bracketed host `[::1]:8000` or regular `host:port`
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| NerError::InvalidConfig("Malformed IPv6 host in URL".into()))?;
        let host_part = after_bracket[..close].to_string();
        let remainder = &after_bracket[close + 1..];
        let port = if let Some(p) = remainder.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| NerError::InvalidConfig(format!("Invalid port '{p}'")))?
        } else if remainder.is_empty() {
            80
        } else {
            return Err(NerError::InvalidConfig("Malformed authority in URL".into()));
        };
        (host_part, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| NerError::InvalidConfig(format!("Invalid port '{p}'")))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    if host.is_empty() {
        return Err(NerError::InvalidConfig(
            "HTTP NER endpoint host is empty".into(),
        ));
    }

    Ok(ParsedHttpUrl {
        host,
        port,
        path_and_query,
    })
}

#[derive(Debug, Deserialize)]
struct RawEntity {
    #[serde(alias = "label", alias = "type", alias = "entity")]
    entity_type: String,
    start: usize,
    end: usize,
    #[serde(default = "default_score", alias = "confidence")]
    score: f32,
}

fn default_score() -> f32 {
    1.0
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawNerResponse {
    Wrapped { entities: Vec<RawEntity> },
    List(Vec<RawEntity>),
}

/// External HTTP NER sidecar recognizer implementing [`EntityRecognizer`].
pub struct HttpNerRecognizer {
    config: HttpNerConfig,
    parsed: ParsedHttpUrl,
}

impl HttpNerRecognizer {
    /// Validates the endpoint URL and constructs a new [`HttpNerRecognizer`].
    pub fn new(config: HttpNerConfig) -> Result<Self, NerError> {
        let parsed = parse_http_url(&config.endpoint_url)?;
        Ok(Self { config, parsed })
    }

    /// Returns the underlying [`HttpNerConfig`].
    pub fn config(&self) -> &HttpNerConfig {
        &self.config
    }

    /// Sends `text` to the configured HTTP NER sidecar and returns normalized
    /// [`NerSpan`]s (or an explicit [`NerError`] for fail-closed handling).
    pub fn try_recognize(&self, text: &str) -> Result<Vec<NerSpan>, NerError> {
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }

        let body_value = match self.config.format {
            HttpNerFormat::Generic => json!({
                "text": text,
                "labels": self.config.labels,
                "threshold": self.config.min_confidence,
            }),
            HttpNerFormat::Presidio => json!({
                "text": text,
                "language": self.config.language,
                "entities": self.config.labels,
                "score_threshold": self.config.min_confidence,
            }),
        };

        let body_bytes = serde_json::to_vec(&body_value)
            .map_err(|e| NerError::Protocol(format!("failed to serialize NER request: {e}")))?;

        let addr_str = format!("{}:{}", self.parsed.host, self.parsed.port);
        let sock_addr = addr_str
            .to_socket_addrs()
            .map_err(|e| {
                NerError::Transport(format!("DNS/address resolution failed for {addr_str}: {e}"))
            })?
            .next()
            .ok_or_else(|| {
                NerError::Transport(format!("no socket addresses resolved for {addr_str}"))
            })?;

        let mut stream = TcpStream::connect_timeout(&sock_addr, self.config.timeout)
            .map_err(|e| NerError::Transport(format!("connect to {addr_str} failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.config.timeout));
        let _ = stream.set_write_timeout(Some(self.config.timeout));

        let host_header = if self.parsed.port == 80 {
            self.parsed.host.clone()
        } else {
            format!("{}:{}", self.parsed.host, self.parsed.port)
        };

        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.parsed.path_and_query,
            host_header,
            body_bytes.len()
        );
        if let Some(ref auth) = self.config.authorization {
            // Strip CR/LF to prevent header injection.
            let clean_auth: String = auth.chars().filter(|&c| c != '\r' && c != '\n').collect();
            req.push_str(&format!("Authorization: {clean_auth}\r\n"));
        }
        req.push_str("\r\n");

        let mut payload = Vec::with_capacity(req.len() + body_bytes.len());
        payload.extend_from_slice(req.as_bytes());
        payload.extend_from_slice(&body_bytes);
        stream
            .write_all(&payload)
            .map_err(|e| NerError::Transport(format!("write to NER sidecar failed: {e}")))?;

        let mut raw_resp = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw_resp.len() + n > MAX_RESPONSE_BYTES {
                        return Err(NerError::Protocol(
                            "NER sidecar response exceeded 4 MiB limit".into(),
                        ));
                    }
                    raw_resp.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    return Err(NerError::Transport(format!(
                        "read from NER sidecar failed: {e}"
                    )))
                }
            }
        }

        let resp_body = parse_http_response_body(&raw_resp)?;
        let parsed: RawNerResponse = serde_json::from_slice(&resp_body)
            .map_err(|e| NerError::Protocol(format!("invalid NER JSON response: {e}")))?;

        let raw_entities = match parsed {
            RawNerResponse::Wrapped { entities } => entities,
            RawNerResponse::List(entities) => entities,
        };

        let mut spans = Vec::with_capacity(raw_entities.len());
        for ent in raw_entities {
            if ent.score < self.config.min_confidence {
                continue;
            }
            let Some(entity_type) = normalize_ner_label(&ent.entity_type) else {
                continue;
            };
            let byte_span = match self.config.offset_unit {
                OffsetUnit::CharOffsets => char_span_to_byte_span(text, ent.start, ent.end),
                OffsetUnit::ByteOffsets => {
                    if ent.start < ent.end
                        && ent.end <= text.len()
                        && text.is_char_boundary(ent.start)
                        && text.is_char_boundary(ent.end)
                    {
                        Some((ent.start, ent.end))
                    } else {
                        None
                    }
                }
            };
            if let Some((b_start, b_end)) = byte_span {
                spans.push(NerSpan::new(
                    entity_type,
                    b_start,
                    b_end,
                    ent.score,
                    self.name(),
                ));
            }
        }

        Ok(spans)
    }
}

impl EntityRecognizer for HttpNerRecognizer {
    fn name(&self) -> &str {
        "http-ner"
    }

    fn recognize(&self, text: &str, _key_context: Option<&str>) -> Vec<NerSpan> {
        // Fail-open when invoked via the infallible trait method; callers
        // requiring fail-closed semantics should call `try_recognize()` directly.
        self.try_recognize(text).unwrap_or_default()
    }
}

fn parse_http_response_body(raw: &[u8]) -> Result<Vec<u8>, NerError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            NerError::Protocol("malformed HTTP response (missing header separator)".into())
        })?;

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| NerError::Protocol("non-UTF-8 HTTP response headers".into()))?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| NerError::Protocol("empty HTTP status line".into()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| NerError::Protocol(format!("invalid HTTP status line '{status_line}'")))?;

    if !(200..300).contains(&status_code) {
        return Err(NerError::Protocol(format!(
            "NER sidecar returned HTTP {status_code}"
        )));
    }

    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let body = &raw[header_end + 4..];
    if is_chunked {
        decode_chunked_body(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, NerError> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| NerError::Protocol("malformed chunked response".into()))?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| NerError::Protocol("invalid chunk size header".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| NerError::Protocol(format!("invalid hex chunk size '{size_str}'")))?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(NerError::Protocol("truncated chunked response".into()));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pii_core::EntityType;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_mock_ner_server(response_json: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_json.len(),
                    response_json
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        format!("http://{}/v1/ner", addr)
    }

    #[test]
    fn parses_generic_gliner_response_with_unicode_char_offsets() {
        // Text has an emoji (4 UTF-8 bytes, 1 Unicode char) before the name!
        let text = "👋 Halo Budi Santoso";
        // Char indices: '👋'=0, ' '=1, 'H'=2,'a'=3,'l'=4,'o'=5,' '=6, 'B'=7 .. 'o'=19
        let url = spawn_mock_ner_server(
            r#"{"entities":[{"label":"PERSON","start":7,"end":19,"score":0.93}]}"#,
        );
        let client = HttpNerRecognizer::new(HttpNerConfig::new(url)).unwrap();
        let spans = client.try_recognize(text).unwrap();

        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].entity_type, EntityType::Person);
        assert_eq!(&text[spans[0].start..spans[0].end], "Budi Santoso");
    }

    #[test]
    fn parses_presidio_array_response() {
        let text = "Ship to 742 Evergreen Terrace for Sarah Johnson";
        let url = spawn_mock_ner_server(
            r#"[{"entity_type":"ADDRESS","start":8,"end":29,"score":0.89},{"entity_type":"PERSON","start":34,"end":47,"score":0.94}]"#,
        );
        let mut cfg = HttpNerConfig::new(url);
        cfg.format = HttpNerFormat::Presidio;
        let client = HttpNerRecognizer::new(cfg).unwrap();
        let spans = client.try_recognize(text).unwrap();

        assert_eq!(spans.len(), 2);
        assert_eq!(&text[spans[0].start..spans[0].end], "742 Evergreen Terrace");
        assert_eq!(&text[spans[1].start..spans[1].end], "Sarah Johnson");
    }

    #[test]
    fn rejects_invalid_url_scheme() {
        let err = HttpNerRecognizer::new(HttpNerConfig::new("ftp://localhost:8000/ner")).err();
        assert!(err.is_some());
    }
}
