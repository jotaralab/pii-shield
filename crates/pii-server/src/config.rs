//! Environment-driven configuration for `pii-server`.
//!
//! Every value is read from environment variables at startup. Invalid or
//! missing required values fail fast with a descriptive message and a
//! non-zero exit code.

use pii_core::TokenFormat;
use pii_ner::HttpNerFormat;
use std::net::SocketAddr;

/// NER execution mode for `pii-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NerMode {
    /// Structured DFA + checksums only (default).
    #[default]
    Off,
    /// Built-in zero-ML contextual NER (Indonesian + English names, addresses,
    /// locations, organizations, social handles).
    Contextual,
    /// External HTTP NER sidecar only (GLiNER / Presidio / generic JSON).
    Http,
    /// Built-in contextual NER + external HTTP NER sidecar merged together.
    Hybrid,
    /// Local ONNX Runtime token-classification NER only (requires `--features onnx`).
    Onnx,
    /// Built-in contextual NER + local ONNX Runtime NER merged together (requires `--features onnx`).
    HybridOnnx,
}

/// Optional NER configuration for `pii-server`.
#[derive(Clone)]
pub struct NerServerConfig {
    pub mode: NerMode,
    pub endpoint_url: Option<String>,
    pub format: HttpNerFormat,
    pub timeout_ms: u64,
    pub min_confidence: f32,
    pub auth_header: Option<String>,
    pub fail_closed: bool,
    pub language: String,
    pub onnx_model_path: Option<String>,
    pub onnx_tokenizer_path: Option<String>,
    pub onnx_config_path: Option<String>,
    pub onnx_max_seq_len: usize,
    pub onnx_threads: usize,
}

impl Default for NerServerConfig {
    fn default() -> Self {
        Self {
            mode: NerMode::Off,
            endpoint_url: None,
            format: HttpNerFormat::Generic,
            timeout_ms: 500,
            min_confidence: 0.5,
            auth_header: None,
            fail_closed: false,
            language: "en".to_string(),
            onnx_model_path: None,
            onnx_tokenizer_path: None,
            onnx_config_path: None,
            onnx_max_seq_len: 512,
            onnx_threads: 2,
        }
    }
}

impl std::fmt::Debug for NerServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NerServerConfig")
            .field("mode", &self.mode)
            .field("endpoint_url", &self.endpoint_url)
            .field("format", &self.format)
            .field("timeout_ms", &self.timeout_ms)
            .field("min_confidence", &self.min_confidence)
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "<redacted>"),
            )
            .field("fail_closed", &self.fail_closed)
            .field("language", &self.language)
            .field("onnx_model_path", &self.onnx_model_path)
            .field("onnx_tokenizer_path", &self.onnx_tokenizer_path)
            .field("onnx_config_path", &self.onnx_config_path)
            .field("onnx_max_seq_len", &self.onnx_max_seq_len)
            .field("onnx_threads", &self.onnx_threads)
            .finish()
    }
}

/// Resolved startup configuration.
#[derive(Clone)]
pub struct Config {
    /// Socket address to bind (e.g. `0.0.0.0:8080` in Kubernetes,
    /// `127.0.0.1:8080` as a localhost sidecar).
    pub bind_addr: SocketAddr,
    /// Token format: stateless-sealed (self-contained tokens) or redis.
    pub token_format: TokenFormat,
    /// 32-byte session key for `stateless-sealed` and `redis` modes.
    pub seal_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Redis connection URL, required when `token_format` is `redis`.
    pub redis_url: Option<String>,
    /// Maximum accepted HTTP request body size in bytes.
    pub max_body_bytes: usize,
    /// Log output format: `json` (default) or `pretty`.
    pub log_format: LogFormat,
    /// Enabled PII rule locales (default: `global,id,us,eu,sg`).
    pub locales: Vec<String>,
    /// Optional Stage-4 NER configuration.
    pub ner: NerServerConfig,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("token_format", &self.token_format)
            .field("seal_key", &self.seal_key.as_ref().map(|_| "<redacted>"))
            .field("redis_url", &self.redis_url.as_ref().map(|_| "<redacted>"))
            .field("max_body_bytes", &self.max_body_bytes)
            .field("log_format", &self.log_format)
            .field("locales", &self.locales)
            .field("ner", &self.ner)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

/// What went wrong while reading configuration.
#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "configuration error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Reads configuration from the process environment, failing fast.
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_addr = parse_bind_addr(env_opt("PII_BIND_ADDR")?, "0.0.0.0:8080")?;

        let token_format_raw = env_opt("PII_TOKEN_FORMAT")?
            .or(env_opt("PII_SHIELD_TOKEN_FORMAT")?)
            .unwrap_or_else(|| "stateless-sealed".into());
        let token_format = match token_format_raw.as_str() {
            "stateless-sealed" => TokenFormat::StatelessSealed,
            "redis" | "compact-hash" => TokenFormat::CompactHash,
            other => {
                return Err(ConfigError(format!(
                    "PII_TOKEN_FORMAT: unknown value '{other}' (expected 'stateless-sealed' or 'redis')"
                )))
            }
        };

        let raw_seal_key = env_opt("PII_SEAL_KEY")?.or(env_opt("PII_SHIELD_SESSION_KEY")?);
        let seal_key = parse_seal_key(raw_seal_key, token_format_raw.as_str())?;
        let redis_url = match token_format {
            TokenFormat::CompactHash => Some(
                env_opt("PII_REDIS_URL")?
                    .or(env_opt("PII_SHIELD_REDIS_URL")?)
                    .or(env_opt("PII_SHIELD_VALKEY_URL")?)
                    .ok_or_else(|| ConfigError("PII_REDIS_URL is required but not set".into()))?,
            ),
            _ => None,
        };

        const MAX_ALLOWED_BODY_BYTES: usize = 64 * 1024 * 1024;
        let max_body_bytes = match env_opt("PII_MAX_BODY_BYTES")? {
            Some(v) => {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| ConfigError("PII_MAX_BODY_BYTES: not a valid usize".into()))?;
                if parsed == 0 || parsed > MAX_ALLOWED_BODY_BYTES {
                    return Err(ConfigError(format!(
                        "PII_MAX_BODY_BYTES: must be between 1 and {MAX_ALLOWED_BODY_BYTES}"
                    )));
                }
                parsed
            }
            None => 1_048_576,
        };

        let locales_raw = env_opt("PII_LOCALES")?.unwrap_or_else(|| "global,id".into());
        let locales: Vec<String> = locales_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if locales.is_empty() {
            return Err(ConfigError("PII_LOCALES must not be empty".into()));
        }

        let log_format = match env_opt("PII_LOG_FORMAT")?
            .unwrap_or_else(|| "json".into())
            .as_str()
        {
            "json" => LogFormat::Json,
            "pretty" => LogFormat::Pretty,
            other => {
                return Err(ConfigError(format!(
                    "PII_LOG_FORMAT: unknown value '{other}' (expected 'json' or 'pretty')"
                )))
            }
        };

        let ner = parse_ner_from_env()?;

        Ok(Config {
            bind_addr,
            token_format,
            seal_key,
            redis_url,
            max_body_bytes,
            log_format,
            locales,
            ner,
        })
    }
}

fn parse_ner_from_env() -> Result<NerServerConfig, ConfigError> {
    let mode_raw = env_opt("PII_NER_MODE")?
        .or(env_opt("PII_SHIELD_NER_MODE")?)
        .unwrap_or_else(|| "off".into())
        .to_ascii_lowercase();

    let mode = match mode_raw.as_str() {
        "off" | "none" | "disabled" => NerMode::Off,
        "contextual" | "heuristic" => NerMode::Contextual,
        "http" | "sidecar" => NerMode::Http,
        "hybrid" => NerMode::Hybrid,
        "onnx" => NerMode::Onnx,
        "hybrid-onnx" | "hybrid_onnx" => NerMode::HybridOnnx,
        other => {
            return Err(ConfigError(format!(
                "PII_NER_MODE: unknown value '{other}' (expected 'off', 'contextual', 'http', 'hybrid', 'onnx', or 'hybrid-onnx')"
            )))
        }
    };

    let endpoint_url = env_opt("PII_NER_ENDPOINT")?.or(env_opt("PII_SHIELD_NER_ENDPOINT")?);
    if matches!(mode, NerMode::Http | NerMode::Hybrid) && endpoint_url.is_none() {
        return Err(ConfigError(
            "PII_NER_ENDPOINT is required when PII_NER_MODE is 'http' or 'hybrid'".into(),
        ));
    }

    let onnx_model_path = env_opt("PII_NER_ONNX_MODEL")?.or(env_opt("PII_SHIELD_NER_ONNX_MODEL")?);
    let onnx_tokenizer_path =
        env_opt("PII_NER_ONNX_TOKENIZER")?.or(env_opt("PII_SHIELD_NER_ONNX_TOKENIZER")?);
    let onnx_config_path =
        env_opt("PII_NER_ONNX_CONFIG")?.or(env_opt("PII_SHIELD_NER_ONNX_CONFIG")?);
    let onnx_max_seq_len = match env_opt("PII_NER_ONNX_MAX_SEQ_LEN")?
        .or(env_opt("PII_SHIELD_NER_ONNX_MAX_SEQ_LEN")?)
    {
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|&n| (16..=4096).contains(&n))
            .ok_or_else(|| {
                ConfigError(
                    "PII_NER_ONNX_MAX_SEQ_LEN: must be an integer between 16 and 4096".into(),
                )
            })?,
        None => 512,
    };
    let onnx_threads =
        match env_opt("PII_NER_ONNX_THREADS")?.or(env_opt("PII_SHIELD_NER_ONNX_THREADS")?) {
            Some(v) => v
                .parse::<usize>()
                .ok()
                .filter(|&n| (1..=64).contains(&n))
                .ok_or_else(|| {
                    ConfigError("PII_NER_ONNX_THREADS: must be an integer between 1 and 64".into())
                })?,
            None => 2,
        };

    if matches!(mode, NerMode::Onnx | NerMode::HybridOnnx) {
        #[cfg(not(feature = "onnx"))]
        return Err(ConfigError(
            "PII_NER_MODE='onnx'/'hybrid-onnx' requires pii-server built with `--features onnx`"
                .into(),
        ));

        #[cfg(feature = "onnx")]
        if onnx_model_path.is_none() || onnx_tokenizer_path.is_none() || onnx_config_path.is_none()
        {
            return Err(ConfigError(
                "PII_NER_ONNX_MODEL, PII_NER_ONNX_TOKENIZER, and PII_NER_ONNX_CONFIG are required when PII_NER_MODE is 'onnx' or 'hybrid-onnx'".into(),
            ));
        }
    }

    let format_raw = env_opt("PII_NER_FORMAT")?
        .unwrap_or_else(|| "generic".into())
        .to_ascii_lowercase();
    let format = match format_raw.as_str() {
        "generic" | "gliner" => HttpNerFormat::Generic,
        "presidio" => HttpNerFormat::Presidio,
        other => {
            return Err(ConfigError(format!(
                "PII_NER_FORMAT: unknown value '{other}' (expected 'generic' or 'presidio')"
            )))
        }
    };

    let timeout_ms = match env_opt("PII_NER_TIMEOUT_MS")? {
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|&ms| ms > 0 && ms <= 30_000)
            .ok_or_else(|| {
                ConfigError("PII_NER_TIMEOUT_MS: must be an integer between 1 and 30000".into())
            })?,
        None => 500,
    };

    let min_confidence = match env_opt("PII_NER_MIN_CONFIDENCE")? {
        Some(v) => v
            .parse::<f32>()
            .ok()
            .filter(|&c| (0.0..=1.0).contains(&c))
            .ok_or_else(|| {
                ConfigError("PII_NER_MIN_CONFIDENCE: must be a float between 0.0 and 1.0".into())
            })?,
        None => 0.5,
    };

    let auth_header = env_opt("PII_NER_AUTH_HEADER")?;
    let fail_closed = matches!(
        env_opt("PII_NER_FAIL_CLOSED")?
            .unwrap_or_else(|| "false".into())
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let language = env_opt("PII_NER_LANGUAGE")?.unwrap_or_else(|| "en".into());

    Ok(NerServerConfig {
        mode,
        endpoint_url,
        format,
        timeout_ms,
        min_confidence,
        auth_header,
        fail_closed,
        language,
        onnx_model_path,
        onnx_tokenizer_path,
        onnx_config_path,
        onnx_max_seq_len,
        onnx_threads,
    })
}

/// `Ok(None)` when unset or empty; error when not valid UTF-8.
fn env_opt(name: &str) -> Result<Option<String>, ConfigError> {
    match std::env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(Some(v.trim().to_string())),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(ConfigError(format!("{name}: value is not valid UTF-8")))
        }
    }
}

fn parse_bind_addr(raw: Option<String>, default: &str) -> Result<SocketAddr, ConfigError> {
    let value = raw.unwrap_or_else(|| default.to_string());
    value
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError(format!("PII_BIND_ADDR: invalid socket address '{value}'")))
}

/// Parses `PII_SEAL_KEY` as 32 raw bytes encoded as hex (64 chars), base64
/// (44 chars), or a raw 32-byte string. Always required: the redis store also
/// seals vault entries with this key.
fn parse_seal_key(
    raw: Option<String>,
    _token_format: &str,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, ConfigError> {
    let raw = raw.map(zeroize::Zeroizing::new);
    let key_bytes: zeroize::Zeroizing<Vec<u8>> = match raw {
        Some(value) => {
            if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                zeroize::Zeroizing::new(
                    hex::decode(value.as_str())
                        .map_err(|_| ConfigError("PII_SEAL_KEY: invalid hex".into()))?,
                )
            } else if value.len() == 44 && value.ends_with('=') {
                zeroize::Zeroizing::new(
                    base64_decode(value.as_str())
                        .map_err(|_| ConfigError("PII_SEAL_KEY: invalid base64".into()))?,
                )
            } else if value.len() == 32 {
                zeroize::Zeroizing::new(value.as_bytes().to_vec())
            } else {
                return Err(ConfigError(
                    "PII_SEAL_KEY: expected 64-char hex, base64 (44 chars), or 32 raw bytes \
                     encoding a 32-byte key"
                        .into(),
                ));
            }
        }
        None => zeroize::Zeroizing::new(Vec::new()),
    };

    if key_bytes.is_empty() {
        return Err(ConfigError("PII_SEAL_KEY is required but not set".into()));
    }

    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    if key_bytes.len() != 32 {
        return Err(ConfigError(
            "PII_SEAL_KEY: key must be exactly 32 bytes".into(),
        ));
    }
    key.copy_from_slice(&key_bytes);

    if key.iter().all(|b| *b == 0) {
        return Err(ConfigError(
            "PII_SEAL_KEY: all-zero key is not allowed".into(),
        ));
    }

    Ok(Some(key))
}

/// Minimal std-alphabet base64 decoder (avoids pulling a new dependency).
fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in input.as_bytes() {
        if b == b'=' {
            break;
        }
        let v = ALPHABET.iter().position(|&a| a == b).ok_or(())?;
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

    #[test]
    fn defaults() {
        let cfg = Config {
            bind_addr: parse_bind_addr(None, "0.0.0.0:8080").unwrap(),
            token_format: TokenFormat::StatelessSealed,
            seal_key: parse_seal_key(Some(HEX_KEY.into()), "stateless-sealed").unwrap(),
            redis_url: None,
            max_body_bytes: 1_048_576,
            log_format: LogFormat::Json,
            locales: vec![
                "global".into(),
                "id".into(),
                "us".into(),
                "eu".into(),
                "sg".into(),
            ],
            ner: NerServerConfig::default(),
        };
        assert_eq!(cfg.bind_addr.to_string(), "0.0.0.0:8080");
        assert!(cfg.redis_url.is_none());
        assert_eq!(cfg.seal_key.unwrap().as_ref(), &[0xa1u8; 32]);
    }

    #[test]
    fn hex_seal_key() {
        let key = parse_seal_key(Some(HEX_KEY.into()), "stateless-sealed")
            .unwrap()
            .unwrap();
        assert_eq!(key.as_ref(), &[0xa1u8; 32]);
    }

    #[test]
    fn base64_seal_key() {
        let value = base64::encode(&[0xa1u8; 32]);
        let key = parse_seal_key(Some(value), "stateless-sealed")
            .unwrap()
            .unwrap();
        assert_eq!(key.as_ref(), &[0xa1u8; 32]);
    }

    #[test]
    fn missing_key_errors_in_both_modes() {
        let err = parse_seal_key(None, "stateless-sealed").unwrap_err();
        assert!(err.0.contains("required"));
        assert!(parse_seal_key(None, "redis").is_err());
    }

    #[test]
    fn rejects_all_zero_key() {
        let err = parse_seal_key(Some("00".repeat(32)), "redis").unwrap_err();
        assert!(err.0.contains("all-zero"));
    }

    #[test]
    fn rejects_bad_bind_addr() {
        let err = parse_bind_addr(Some("not-an-addr".into()), "0.0.0.0:8080").unwrap_err();
        assert!(err.0.contains("PII_BIND_ADDR"));
    }

    #[test]
    fn base64_roundtrip_matches_hex() {
        let bytes = base64_decode(&base64::encode(&[0xa1u8; 32])).unwrap();
        assert_eq!(bytes, vec![0xa1u8; 32]);
    }

    /// Local base64 encoder for the tests above (std alphabet).
    mod base64 {
        pub fn encode(data: &[u8]) -> String {
            const ALPHABET: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b = [
                    chunk[0],
                    chunk.get(1).copied().unwrap_or(0),
                    chunk.get(2).copied().unwrap_or(0),
                ];
                let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
                out.push(ALPHABET[(n >> 18) as usize & 63] as char);
                out.push(ALPHABET[(n >> 12) as usize & 63] as char);
                out.push(if chunk.len() > 1 {
                    ALPHABET[(n >> 6) as usize & 63] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    ALPHABET[n as usize & 63] as char
                } else {
                    '='
                });
            }
            out
        }
    }
}
