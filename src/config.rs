use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::BufRead;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

#[derive(Debug, Clone)]
pub struct Options {
    pub config_dir: String,
    pub proxy_addr: String,
    pub admin_addr: String,
    pub health_url: String,
    pub health_interval: Duration,
    pub health_timeout: Duration,
    pub dial_timeout: Duration,
    pub response_header_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub max_active: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            config_dir: "/etc/wgproxy/wireguard".to_string(),
            proxy_addr: "0.0.0.0:8080".to_string(),
            admin_addr: "127.0.0.1:9090".to_string(),
            health_url: "https://www.gstatic.com/generate_204".to_string(),
            health_interval: Duration::from_secs(30),
            health_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(15),
            response_header_timeout: Duration::from_secs(30),
            shutdown_timeout: Duration::from_secs(15),
            max_active: 256,
        }
    }
}

impl Options {
    pub fn load_from_env() -> Result<Self, String> {
        let mut o = Self::default();

        for (name, target) in [
            ("WG_CONFIG_DIR", &mut o.config_dir),
            ("PROXY_ADDR", &mut o.proxy_addr),
            ("ADMIN_ADDR", &mut o.admin_addr),
            ("HEALTHCHECK_URL", &mut o.health_url),
        ] {
            if let Ok(val) = std::env::var(name) {
                if val.is_empty() {
                    return Err(format!("{name} must not be empty"));
                }
                *target = val;
            }
        }

        for (name, target) in [
            ("HEALTHCHECK_INTERVAL", &mut o.health_interval),
            ("HEALTHCHECK_TIMEOUT", &mut o.health_timeout),
            ("DIAL_TIMEOUT", &mut o.dial_timeout),
            ("RESPONSE_HEADER_TIMEOUT", &mut o.response_header_timeout),
            ("SHUTDOWN_TIMEOUT", &mut o.shutdown_timeout),
        ] {
            if let Ok(val) = std::env::var(name) {
                let d = parse_go_duration(&val)
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| format!("{name} must be a positive duration"))?;
                *target = d;
            }
        }

        if let Ok(val) = std::env::var("MAX_ACTIVE") {
            let n: usize = val
                .parse()
                .map_err(|_| "MAX_ACTIVE must be a positive integer".to_string())?;
            if n < 1 {
                return Err("MAX_ACTIVE must be a positive integer".to_string());
            }
            o.max_active = n;
        }

        o.proxy_addr =
            normalize_listen_address(&o.proxy_addr).map_err(|e| format!("PROXY_ADDR: {e}"))?;
        validate_admin_address(&o.admin_addr)?;
        parse_health_url(&o.health_url)?;

        Ok(o)
    }
}

/// Parses Go `time.ParseDuration` syntax (e.g. `10s`, `1m30s`, `500ms`, `1.5h`).
/// Returns `None` on invalid syntax or negative durations.
pub fn parse_go_duration(input: &str) -> Option<Duration> {
    let s = input;
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let s = s.strip_prefix('+').unwrap_or(s);
    if s == "0" {
        return Some(Duration::ZERO);
    }

    let mut rest = s;
    let mut total_nanos: u128 = 0;

    while !rest.is_empty() {
        let mut int_part: u128 = 0;
        let mut frac_part: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut has_int = false;
        let mut has_frac = false;

        let bytes = rest.as_bytes();
        let mut i = 0;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            has_int = true;
            int_part = int_part
                .checked_mul(10)?
                .checked_add((bytes[i] - b'0') as u128)?;
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                has_frac = true;
                if frac_scale < 1_000_000_000_000 {
                    frac_part = frac_part
                        .checked_mul(10)?
                        .checked_add((bytes[i] - b'0') as u128)?;
                    frac_scale *= 10;
                }
                i += 1;
            }
        }
        if !has_int && !has_frac {
            return None;
        }

        rest = &rest[i..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];

        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return None,
        };

        let part_ns = int_part
            .checked_mul(unit_ns)?
            .checked_add(frac_part.checked_mul(unit_ns)? / frac_scale)?;
        total_nanos = total_nanos.checked_add(part_ns)?;
    }

    let secs = u64::try_from(total_nanos / 1_000_000_000).ok()?;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, nanos))
}

pub fn split_host_port(address: &str) -> Result<(&str, &str), String> {
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "expected host:port".to_string())?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "expected host:port".to_string())?;
        Ok((host, port))
    } else {
        let colon = address
            .rfind(':')
            .ok_or_else(|| "expected host:port".to_string())?;
        let host = &address[..colon];
        if host.contains(':') {
            return Err("expected host:port".to_string());
        }
        let port = &address[colon + 1..];
        Ok((host, port))
    }
}

pub fn parse_port(value: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("port must be an integer between 1 and 65535".to_string());
    }
    let n: u16 = value
        .parse()
        .map_err(|_| "port must be an integer between 1 and 65535".to_string())?;
    if n == 0 {
        return Err("port must be an integer between 1 and 65535".to_string());
    }
    Ok(n)
}

pub fn normalize_listen_address(address: &str) -> Result<String, String> {
    let (host, port) = split_host_port(address)?;
    let port_num = parse_port(port)?;
    if host.is_empty() {
        Ok(format!("0.0.0.0:{port_num}"))
    } else {
        Ok(address.to_string())
    }
}

pub fn parse_authority(address: &str) -> Result<(String, u16), String> {
    let (host, port) = split_host_port(address)
        .map_err(|_| "expected a nonempty host and explicit port".to_string())?;
    if host.is_empty() {
        return Err("expected a nonempty host and explicit port".to_string());
    }
    if host.bytes().any(|b| {
        matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'?' | b'#' | b'@' | b'\\' | b'%'
        )
    }) {
        return Err("invalid destination host".to_string());
    }
    if host.contains(':') {
        let ip: IpAddr = host
            .parse()
            .map_err(|_| "invalid IPv6 destination".to_string())?;
        if !ip.is_ipv6() {
            return Err("invalid IPv6 destination".to_string());
        }
    }
    let port_num = parse_port(port)?;
    Ok((host.to_string(), port_num))
}

pub fn validate_admin_address(address: &str) -> Result<(), String> {
    let (host, _port) = parse_authority(address).map_err(|e| format!("ADMIN_ADDR: {e}"))?;
    let ip: IpAddr = host
        .parse()
        .map_err(|_| "ADMIN_ADDR must use a numeric loopback address".to_string())?;
    if !ip.is_loopback() {
        return Err("ADMIN_ADDR must use a numeric loopback address".to_string());
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

/// Validates an absolute HTTP or HTTPS URL (no credentials, no fragment, valid authority).
pub fn parse_http_url(raw: &str, allow_https: bool) -> Result<ParsedUrl, String> {
    if raw.contains('#') {
        return Err("URL must not contain a fragment".to_string());
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| "expected an absolute URL".to_string())?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && (!allow_https || scheme_lower != "https") {
        return Err("unsupported URL scheme".to_string());
    }

    let (authority_raw, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path_and_query = if path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query.to_string()
    };

    if authority_raw.is_empty() || authority_raw.contains('@') || authority_raw.ends_with(':') {
        return Err("invalid URL authority".to_string());
    }

    let (host, port) = if let Some(bracketed) = authority_raw.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "invalid URL authority".to_string())?;
        let host = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            if scheme_lower == "https" { 443 } else { 80 }
        } else {
            let p = after
                .strip_prefix(':')
                .ok_or_else(|| "invalid URL authority".to_string())?;
            parse_port(p)?
        };
        (host, port)
    } else if let Some((h, p)) = authority_raw.rsplit_once(':') {
        if h.contains(':') {
            return Err("invalid URL authority".to_string());
        }
        (h, parse_port(p)?)
    } else {
        let default_port = if scheme_lower == "https" { 443 } else { 80 };
        (authority_raw, default_port)
    };

    let joined = join_host_port(host, port);
    let (validated_host, validated_port) = parse_authority(&joined)?;

    Ok(ParsedUrl {
        scheme: scheme_lower,
        host: validated_host,
        port: validated_port,
        host_header: authority_raw.to_string(),
        path_and_query,
    })
}

pub fn parse_health_url(raw: &str) -> Result<ParsedUrl, String> {
    parse_http_url(raw, true).map_err(|e| {
        format!("HEALTHCHECK_URL must be an absolute HTTP or HTTPS URL without credentials or a fragment: {e}")
    })
}

pub fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone)]
pub struct ProfileConfig {
    pub id: String,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub addresses: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub allowed_ips: Vec<IpPrefix>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub keepalive: u16,
    pub mtu: u16,
    pub ipv6: bool,
}

pub fn load_configs(directory: &Path) -> Result<Vec<ProfileConfig>, String> {
    let entries =
        fs::read_dir(directory).map_err(|e| format!("read configuration directory: {e}"))?;

    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read configuration directory: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".conf") {
            names.push((name, entry.path()));
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    let mut configs = Vec::with_capacity(names.len());
    for (name, path) in names {
        let file = fs::File::open(&path).map_err(|e| format!("open {name}: {e}"))?;
        let mut config =
            parse_config(std::io::BufReader::new(file)).map_err(|e| format!("{name}: {e}"))?;
        let id = name.strip_suffix(".conf").unwrap_or("");
        if id.is_empty() {
            return Err("configuration filename must have a nonempty profile ID".to_string());
        }
        config.id = id.to_string();
        configs.push(config);
    }

    if configs.is_empty() {
        return Err(format!("no .conf files in {}", directory.display()));
    }

    Ok(configs)
}

pub fn parse_config<R: BufRead>(reader: R) -> Result<ProfileConfig, String> {
    let mut fields: HashMap<String, Vec<String>> = HashMap::new();
    let mut sections: HashSet<String> = HashSet::new();
    let mut section = String::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line_number = idx + 1;
        let raw_line = line_res.map_err(|e| format!("read configuration: {e}"))?;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') {
            if line != "[Interface]" && line != "[Peer]" {
                return Err(format!("line {line_number}: unsupported section"));
            }
            let sec_name = line.trim_matches(|c| c == '[' || c == ']').to_string();
            if !sections.insert(sec_name.clone()) {
                return Err(format!("line {line_number}: repeated {sec_name} section"));
            }
            section = sec_name;
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "line {line_number}: expected a nonempty key=value inside a section"
            ));
        };
        let key = k.trim();
        let value = v.trim();
        if value.is_empty() || section.is_empty() {
            return Err(format!(
                "line {line_number}: expected a nonempty key=value inside a section"
            ));
        }

        if !supported_field(&section, key) {
            return Err(format!(
                "line {line_number}: unsupported directive {section}.{key}"
            ));
        }

        let name = format!("{section}.{key}");
        let repeatable = matches!(key, "Address" | "DNS" | "AllowedIPs");
        if fields.get(&name).is_some_and(|v| !v.is_empty()) && !repeatable {
            return Err(format!("line {line_number}: duplicate directive {name}"));
        }

        if repeatable {
            let entry = fields.entry(name.clone()).or_default();
            for item in value.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    return Err(format!("line {line_number}: empty item in {name}"));
                }
                entry.push(item.to_string());
            }
        } else {
            fields.insert(name, vec![value.to_string()]);
        }
    }

    if !sections.contains("Interface") || !sections.contains("Peer") {
        return Err("exactly one Interface and one Peer section are required".to_string());
    }

    for required in [
        "Interface.PrivateKey",
        "Interface.Address",
        "Interface.DNS",
        "Peer.PublicKey",
        "Peer.AllowedIPs",
        "Peer.Endpoint",
    ] {
        if fields.get(required).is_none_or(Vec::is_empty) {
            return Err(format!("missing {required}"));
        }
    }

    let private_key = decode_key("Interface.PrivateKey", &fields["Interface.PrivateKey"][0])?;
    let public_key = decode_key("Peer.PublicKey", &fields["Peer.PublicKey"][0])?;
    let preshared_key = match fields.get("Peer.PresharedKey") {
        Some(vals) if !vals.is_empty() => Some(decode_key("Peer.PresharedKey", &vals[0])?),
        _ => None,
    };

    let mut addresses = Vec::new();
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    for value in &fields["Interface.Address"] {
        let prefix =
            parse_ip_prefix(value).ok_or_else(|| "invalid Interface.Address".to_string())?;
        if is_ipv4_mapped(prefix.addr) || prefix.addr.is_unspecified() || prefix.addr.is_multicast()
        {
            return Err("invalid Interface.Address".to_string());
        }
        addresses.push(prefix.addr);
        has_ipv4 |= prefix.addr.is_ipv4();
        has_ipv6 |= prefix.addr.is_ipv6();
    }

    let mut allowed_ips = Vec::new();
    let mut full_ipv4 = false;
    let mut full_ipv6 = false;
    for value in &fields["Peer.AllowedIPs"] {
        let prefix = parse_ip_prefix(value).ok_or_else(|| "invalid Peer.AllowedIPs".to_string())?;
        if is_ipv4_mapped(prefix.addr) {
            return Err("invalid Peer.AllowedIPs".to_string());
        }
        let masked = mask_prefix(prefix);
        allowed_ips.push(masked);
        full_ipv4 |= masked.addr.is_ipv4() && masked.prefix_len == 0;
        full_ipv6 |= masked.addr.is_ipv6() && masked.prefix_len == 0;
    }

    if !has_ipv4 || !full_ipv4 {
        return Err(
            "an IPv4 interface address and 0.0.0.0/0 in AllowedIPs are required".to_string(),
        );
    }

    let ipv6 = has_ipv6 && full_ipv6;

    let mut dns = Vec::new();
    for value in &fields["Interface.DNS"] {
        if value.contains('%') {
            return Err("Interface.DNS entries must be unscoped unicast IP addresses".to_string());
        }
        let addr: IpAddr = value.parse().map_err(|_| {
            "Interface.DNS entries must be unscoped unicast IP addresses".to_string()
        })?;
        if addr.is_unspecified() || addr.is_multicast() || is_ipv4_mapped(addr) {
            return Err("Interface.DNS entries must be unscoped unicast IP addresses".to_string());
        }
        if addr.is_ipv6() && !ipv6 {
            return Err("an IPv6 DNS server requires an IPv6 address and ::/0".to_string());
        }
        dns.push(addr);
    }

    let (endpoint_host, endpoint_port) =
        parse_authority(&fields["Peer.Endpoint"][0]).map_err(|e| format!("Peer.Endpoint: {e}"))?;

    let keepalive = match fields.get("Peer.PersistentKeepalive") {
        Some(vals) if !vals.is_empty() => vals[0]
            .parse::<u16>()
            .map_err(|_| "PersistentKeepalive must be between 0 and 65535".to_string())?,
        _ => 0,
    };

    if let Some(vals) = fields.get("Interface.ListenPort")
        && !vals.is_empty()
    {
        let n = vals[0].parse::<u16>().map_err(|_| {
            "only ListenPort = 0 is supported; local ports are allocated automatically".to_string()
        })?;
        if n != 0 {
            return Err(
                "only ListenPort = 0 is supported; local ports are allocated automatically"
                    .to_string(),
            );
        }
    }

    let mtu = match fields.get("Interface.MTU") {
        Some(vals) if !vals.is_empty() => {
            let n: i32 = vals[0]
                .parse()
                .map_err(|_| "MTU must be between 576 and 65535".to_string())?;
            if !(576..=65535).contains(&n) {
                return Err("MTU must be between 576 and 65535".to_string());
            }
            n as u16
        }
        _ => 1420,
    };

    if ipv6 && mtu < 1280 {
        return Err("IPv6 requires an MTU of at least 1280".to_string());
    }

    Ok(ProfileConfig {
        id: String::new(),
        private_key,
        public_key,
        preshared_key,
        addresses,
        dns,
        allowed_ips,
        endpoint_host,
        endpoint_port,
        keepalive,
        mtu,
        ipv6,
    })
}

fn decode_key(field: &str, raw: &str) -> Result<[u8; 32], String> {
    let bytes = BASE64
        .decode(raw)
        .map_err(|_| format!("{field} must be a base64-encoded 32-byte key"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{field} must be a base64-encoded 32-byte key"))?;
    Ok(arr)
}

fn is_ipv4_mapped(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
        IpAddr::V4(_) => false,
    }
}

fn parse_ip_prefix(value: &str) -> Option<IpPrefix> {
    let (addr_str, len_str) = value.split_once('/')?;
    if addr_str.contains('%') {
        return None;
    }
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix_len: u8 = len_str.parse().ok()?;
    let max_bits = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len > max_bits {
        return None;
    }
    Some(IpPrefix { addr, prefix_len })
}

fn mask_prefix(prefix: IpPrefix) -> IpPrefix {
    match prefix.addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.prefix_len)
            };
            IpPrefix {
                addr: IpAddr::V4(Ipv4Addr::from(bits & mask)),
                prefix_len: prefix.prefix_len,
            }
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix.prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.prefix_len)
            };
            IpPrefix {
                addr: IpAddr::V6(Ipv6Addr::from(bits & mask)),
                prefix_len: prefix.prefix_len,
            }
        }
    }
}

fn supported_field(section: &str, key: &str) -> bool {
    matches!(
        (section, key),
        ("Interface", "PrivateKey")
            | ("Interface", "Address")
            | ("Interface", "DNS")
            | ("Interface", "MTU")
            | ("Interface", "ListenPort")
            | ("Peer", "PublicKey")
            | ("Peer", "PresharedKey")
            | ("Peer", "AllowedIPs")
            | ("Peer", "Endpoint")
            | ("Peer", "PersistentKeepalive")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_config() -> String {
        let key = BASE64.encode([0u8; 32]);
        format!(
            "[Interface]\n\
             # Provider comments are ignored.\n\
             PrivateKey = {key}\n\
             Address = 10.2.0.2/32\n\
             DNS = 10.2.0.1\n\
             [Peer]\n\
             PublicKey = {key}\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = 127.0.0.1:51820\n\
             PersistentKeepalive = 25\n"
        )
    }

    #[test]
    fn config_ipv4_and_ipv6() {
        let cfg = parse_config(Cursor::new(sample_config())).expect("valid ipv4 config");
        assert!(!cfg.ipv6);
        assert_eq!(cfg.mtu, 1420);
        assert_eq!(cfg.keepalive, 25);

        let dual = sample_config().replace(
            "Address = 10.2.0.2/32",
            "Address = 10.2.0.2/32, fd00::2/128",
        );
        let cfg = parse_config(Cursor::new(dual)).expect("valid dual-stack config");
        assert!(cfg.ipv6);
    }

    #[test]
    fn config_rejects_unsupported_or_invalid_input() {
        let key = BASE64.encode([0u8; 32]);
        let cases = [
            (
                "command",
                sample_config().replace(
                    "DNS = 10.2.0.1",
                    "DNS = 10.2.0.1\nPostUp = touch /tmp/unsafe",
                ),
            ),
            ("second peer", format!("{}[Peer]\n", sample_config())),
            (
                "bad key",
                sample_config().replace(&format!("PrivateKey = {key}"), "PrivateKey = not-a-key"),
            ),
            (
                "split tunnel",
                sample_config().replace("0.0.0.0/0, ::/0", "10.0.0.0/8"),
            ),
            (
                "fixed port",
                sample_config().replace("DNS = 10.2.0.1", "DNS = 10.2.0.1\nListenPort = 51820"),
            ),
            (
                "IPv6 DNS without IPv6",
                sample_config().replace("DNS = 10.2.0.1", "DNS = fd00::1"),
            ),
            (
                "missing DNS",
                sample_config().replace("DNS = 10.2.0.1\n", ""),
            ),
            (
                "bad endpoint",
                sample_config().replace("127.0.0.1:51820", "127.0.0.1:0"),
            ),
        ];

        for (name, input) in cases {
            assert!(
                parse_config(Cursor::new(input)).is_err(),
                "expected validation error for {name}"
            );
        }
    }

    #[test]
    fn config_files_sorted_and_invalid_file_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["z.conf", "a.conf", "ignored.txt"] {
            fs::write(dir.path().join(name), sample_config()).expect("write");
        }
        let configs = load_configs(dir.path()).expect("load configs");
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].id, "a");
        assert_eq!(configs[1].id, "z");

        fs::write(dir.path().join("broken.conf"), "invalid").expect("write broken");
        assert!(load_configs(dir.path()).is_err());
    }

    #[test]
    fn authority_validation() {
        for valid in ["example.com:443", "[2001:db8::1]:443", "127.0.0.1:80"] {
            assert!(parse_authority(valid).is_ok(), "expected valid: {valid}");
        }
        for invalid in [
            "example.com",
            ":443",
            "example.com:0",
            "example.com:65536",
            "bad host:80",
            "[fe80::1%eth0]:80",
        ] {
            assert!(
                parse_authority(invalid).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn go_duration_parsing() {
        assert_eq!(parse_go_duration("10s"), Some(Duration::from_secs(10)));
        assert_eq!(parse_go_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_go_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_go_duration("1.5s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_go_duration("250µs"), Some(Duration::from_micros(250)));
        assert_eq!(parse_go_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_go_duration("-5s"), None);
        assert_eq!(parse_go_duration(""), None);
        assert_eq!(parse_go_duration("10d"), None);
    }

    #[test]
    fn http_url_validation() {
        let u = parse_health_url("https://www.gstatic.com/generate_204").expect("valid health url");
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "www.gstatic.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path_and_query, "/generate_204");

        let q = parse_http_url("http://example.com:8080/a?b=1&c=2%203", false).expect("valid");
        assert_eq!(q.path_and_query, "/a?b=1&c=2%203");
        assert!(parse_http_url("https://example.com/", false).is_err());
        assert!(parse_http_url("http://user:pass@example.com/", false).is_err());
        assert!(parse_http_url("http://example.com/#frag", false).is_err());
        assert!(parse_http_url("http://example.com:/", false).is_err());
    }
}
