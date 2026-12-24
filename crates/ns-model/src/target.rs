use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::sensitive::{HostName, UrlValue};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpScheme {
    Http,
    Https,
}

impl HttpScheme {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Уровень доступности цели (раздел 5 спецификации).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ReachLevel {
    #[default]
    None,
    Host,
    Service,
    Resource,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetSpec {
    Host {
        host: HostName,
    },
    HostPort {
        host: HostName,
        port: u16,
    },
    Url {
        scheme: HttpScheme,
        host: HostName,
        port: u16,
        path: String,
        raw: UrlValue,
    },
    UncShare {
        server: HostName,
        share: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetValidationError {
    Empty,
    InvalidHost,
    InvalidPort,
    UnsupportedScheme,
    CredentialsNotAllowed,
    InvalidUncPath,
    ControlCharacters,
}

impl std::fmt::Display for TargetValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "target is empty"),
            Self::InvalidHost => write!(f, "invalid host"),
            Self::InvalidPort => write!(f, "port must be in 1..=65535"),
            Self::UnsupportedScheme => write!(f, "only http:// and https:// schemes are allowed"),
            Self::CredentialsNotAllowed => write!(f, "credentials in URL are rejected"),
            Self::InvalidUncPath => write!(f, "invalid UNC path (expected \\\\SERVER\\SHARE)"),
            Self::ControlCharacters => write!(f, "control characters are not allowed"),
        }
    }
}

impl std::error::Error for TargetValidationError {}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host.contains(char::is_whitespace) || host.contains('/') || host.contains('\\') {
        return false;
    }
    if host.contains(':') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn parse_port(raw: &str) -> Result<u16, TargetValidationError> {
    let port: u16 = raw
        .parse()
        .map_err(|_| TargetValidationError::InvalidPort)?;
    if port == 0 {
        return Err(TargetValidationError::InvalidPort);
    }
    Ok(port)
}

impl TargetSpec {
    pub fn parse(input: &str) -> Result<Self, TargetValidationError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(TargetValidationError::Empty);
        }
        if trimmed.chars().any(char::is_control) {
            return Err(TargetValidationError::ControlCharacters);
        }

        // UNC: \\SERVER\SHARE
        if let Some(rest) = trimmed.strip_prefix(r"\\") {
            let mut parts = rest.splitn(3, '\\');
            let server = parts.next().unwrap_or("");
            let share = parts.next().unwrap_or("");
            if !is_valid_host(server) || share.is_empty() || share.contains(char::is_whitespace) {
                return Err(TargetValidationError::InvalidUncPath);
            }
            return Ok(Self::UncShare {
                server: HostName(server.to_owned()),
                share: share.to_owned(),
            });
        }

        // URL: только http:// или https://
        if let Some(scheme_sep) = trimmed.find("://") {
            let scheme_str = &trimmed[..scheme_sep];
            let scheme = if scheme_str.eq_ignore_ascii_case("http") {
                HttpScheme::Http
            } else if scheme_str.eq_ignore_ascii_case("https") {
                HttpScheme::Https
            } else {
                return Err(TargetValidationError::UnsupportedScheme);
            };
            let rest = &trimmed[scheme_sep + 3..];
            let (authority, path) = match rest.find(['/', '?', '#']) {
                Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
                None => (rest, "/".to_owned()),
            };
            if authority.contains('@') {
                return Err(TargetValidationError::CredentialsNotAllowed);
            }
            if authority.is_empty() {
                return Err(TargetValidationError::InvalidHost);
            }
            let (host, port) = if let Some(b) = authority.strip_prefix('[') {
                let end = b.find(']').ok_or(TargetValidationError::InvalidHost)?;
                let ip_str = &b[..end];
                if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
                    return Err(TargetValidationError::InvalidHost);
                }
                let after = &b[end + 1..];
                let port = if after.is_empty() {
                    scheme.default_port()
                } else if let Some(p) = after.strip_prefix(':') {
                    parse_port(p)?
                } else {
                    return Err(TargetValidationError::InvalidHost);
                };
                (ip_str.to_owned(), port)
            } else if let Some(idx) = authority.rfind(':') {
                let h = &authority[..idx];
                let p = parse_port(&authority[idx + 1..])?;
                (h.to_owned(), p)
            } else {
                (authority.to_owned(), scheme.default_port())
            };
            if !is_valid_host(&host) {
                return Err(TargetValidationError::InvalidHost);
            }
            return Ok(Self::Url {
                scheme,
                host: HostName(host),
                port,
                path,
                raw: UrlValue(trimmed.to_owned()),
            });
        }

        // [IPv6]:PORT
        if let Some(b) = trimmed.strip_prefix('[') {
            let end = b.find(']').ok_or(TargetValidationError::InvalidHost)?;
            let ip_str = &b[..end];
            if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(TargetValidationError::InvalidHost);
            }
            let after = &b[end + 1..];
            if after.is_empty() {
                return Ok(Self::Host {
                    host: HostName(ip_str.to_owned()),
                });
            }
            let p_str = after
                .strip_prefix(':')
                .ok_or(TargetValidationError::InvalidHost)?;
            let port = parse_port(p_str)?;
            return Ok(Self::HostPort {
                host: HostName(ip_str.to_owned()),
                port,
            });
        }

        // Голый IPv6
        if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok(Self::Host {
                host: HostName(trimmed.to_owned()),
            });
        }

        // HOST:PORT
        if let Some(idx) = trimmed.rfind(':') {
            let h = &trimmed[..idx];
            if !is_valid_host(h) {
                return Err(TargetValidationError::InvalidHost);
            }
            let port = parse_port(&trimmed[idx + 1..])?;
            return Ok(Self::HostPort {
                host: HostName(h.to_owned()),
                port,
            });
        }

        if !is_valid_host(trimmed) {
            return Err(TargetValidationError::InvalidHost);
        }
        Ok(Self::Host {
            host: HostName(trimmed.to_owned()),
        })
    }

    pub fn host_str(&self) -> &str {
        match self {
            Self::Host { host } | Self::HostPort { host, .. } | Self::Url { host, .. } => &host.0,
            Self::UncShare { server, .. } => &server.0,
        }
    }

    pub fn host_ip(&self) -> Option<IpAddr> {
        self.host_str().parse().ok()
    }

    pub fn is_ip_literal(&self) -> bool {
        self.host_ip().is_some()
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Host { .. } => None,
            Self::HostPort { port, .. } | Self::Url { port, .. } => Some(*port),
            Self::UncShare { .. } => Some(445),
        }
    }

    pub fn target_id(&self) -> String {
        match self {
            Self::Host { host } => host.0.clone(),
            Self::HostPort { host, port } => format!("{}:{}", host.0, port),
            Self::Url { raw, .. } => raw.0.clone(),
            Self::UncShare { server, share } => format!(r"\\{}\{}", server.0, share),
        }
    }

    pub fn required_reach_level(&self) -> ReachLevel {
        match self {
            Self::Host { .. } => ReachLevel::Host,
            Self::HostPort { .. } => ReachLevel::Service,
            Self::Url { .. } | Self::UncShare { .. } => ReachLevel::Resource,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_targets() {
        assert_eq!(
            TargetSpec::parse("example.com")
                .unwrap()
                .required_reach_level(),
            ReachLevel::Host
        );
        assert_eq!(
            TargetSpec::parse("10.0.0.1:443").unwrap(),
            TargetSpec::HostPort {
                host: HostName("10.0.0.1".into()),
                port: 443
            }
        );
        assert_eq!(
            TargetSpec::parse("https://example.com:8443/app")
                .unwrap()
                .port(),
            Some(8443)
        );
        assert_eq!(
            TargetSpec::parse("[2001:db8::1]:8080").unwrap().port(),
            Some(8080)
        );
        assert_eq!(
            TargetSpec::parse(r"\\fileserver\share").unwrap(),
            TargetSpec::UncShare {
                server: HostName("fileserver".into()),
                share: "share".into(),
            }
        );
    }

    #[test]
    fn rejects_invalid_targets() {
        assert_eq!(TargetSpec::parse(""), Err(TargetValidationError::Empty));
        assert_eq!(
            TargetSpec::parse("ftp://example.com/"),
            Err(TargetValidationError::UnsupportedScheme)
        );
        assert_eq!(
            TargetSpec::parse("https://user:pass@example.com/"),
            Err(TargetValidationError::CredentialsNotAllowed)
        );
        assert_eq!(
            TargetSpec::parse("example.com:0"),
            Err(TargetValidationError::InvalidPort)
        );
        assert_eq!(
            TargetSpec::parse("example.com:65536"),
            Err(TargetValidationError::InvalidPort)
        );
        assert_eq!(
            TargetSpec::parse(r"\\server\"),
            Err(TargetValidationError::InvalidUncPath)
        );
        assert_eq!(
            TargetSpec::parse("host\nname"),
            Err(TargetValidationError::ControlCharacters)
        );
    }
}
