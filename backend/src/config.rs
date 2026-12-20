use ipnet::IpNet;
use std::{env, net::IpAddr};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub database_url: String,
    pub bind_addr: String,
    pub cookie_secure: bool,
    pub encryption_key: [u8; 32],
    pub session_idle_timeout_secs: i64,
    pub session_absolute_timeout_secs: i64,
    pub session_renewal_interval_secs: i64,
    pub reauth_window_secs: i64,
    pub allowed_origin: String,
    /// Peers allowed to set `X-Forwarded-For` (reverse proxies). Empty = use the socket address only.
    pub trusted_proxies: Vec<IpNet>,
}

impl AppConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite:./data/pdns_client.db".to_string());
        let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let cookie_secure = env::var("COOKIE_SECURE")
            .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let key_hex = env::var("ENCRYPTION_KEY").unwrap_or_default();
        let encryption_key = decode_hex_key(&key_hex)?;

        let session_idle_timeout_secs = env::var("SESSION_IDLE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1800); // 30 minutes
        let session_absolute_timeout_secs = env::var("SESSION_ABSOLUTE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(28800); // 8 hours
        let session_renewal_interval_secs = env::var("SESSION_RENEWAL_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(900); // 15 minutes
        let reauth_window_secs = env::var("REAUTH_WINDOW_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(300); // 5 minutes
        let allowed_origin =
            env::var("ALLOWED_ORIGIN").unwrap_or_else(|_| "http://localhost:5173".to_string());
        let trusted_proxies = parse_trusted_proxies(&env::var("TRUSTED_PROXIES").unwrap_or_default())?;

        Ok(Self {
            database_url,
            bind_addr,
            cookie_secure,
            encryption_key,
            session_idle_timeout_secs,
            session_absolute_timeout_secs,
            session_renewal_interval_secs,
            reauth_window_secs,
            allowed_origin,
            trusted_proxies,
        })
    }

    /// OWASP Session Management Cheat Sheet:
    /// Generic cookie name without framework fingerprinting; uses `__Host-` prefix when Secure=true.
    pub fn session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-sid"
        } else {
            "sid"
        }
    }
}

/// Parses a comma-separated list of IPs and CIDRs, e.g. `10.0.0.1, 172.16.0.0/12`.
fn parse_trusted_proxies(list: &str) -> anyhow::Result<Vec<IpNet>> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| anyhow::anyhow!("TRUSTED_PROXIES contains an invalid IP or CIDR: {}", s))
        })
        .collect()
}

/// The key that used to ship as a default and in `.env.example`; it is public, so refuse it.
const PUBLIC_EXAMPLE_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn decode_hex_key(hex: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.is_empty() {
        anyhow::bail!("ENCRYPTION_KEY is not set. Generate one with: openssl rand -hex 32");
    }
    if trimmed.eq_ignore_ascii_case(PUBLIC_EXAMPLE_KEY) {
        anyhow::bail!(
            "ENCRYPTION_KEY is the public example value. Generate a new one with: openssl rand -hex 32"
        );
    }
    if trimmed.len() != 64 {
        anyhow::bail!("ENCRYPTION_KEY must be 64 hex characters (32 bytes)");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("ENCRYPTION_KEY contains invalid hex characters"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_key_rejects_missing_and_public_example() {
        assert!(decode_hex_key("").is_err());
        assert!(decode_hex_key(PUBLIC_EXAMPLE_KEY).is_err());
        assert!(decode_hex_key(&PUBLIC_EXAMPLE_KEY.to_uppercase()).is_err());
        assert_eq!(decode_hex_key(&"ab".repeat(32)).unwrap(), [0xab; 32]);
    }

    #[test]
    fn test_parse_trusted_proxies() {
        assert!(parse_trusted_proxies("").unwrap().is_empty());
        let nets = parse_trusted_proxies("10.0.0.1, 172.16.0.0/12,::1").unwrap();
        assert_eq!(nets.len(), 3);
        assert!(nets[0].contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(nets[1].contains(&"172.20.1.1".parse::<IpAddr>().unwrap()));
        assert!(parse_trusted_proxies("10.0.0.1, nonsense").is_err());
    }
}
