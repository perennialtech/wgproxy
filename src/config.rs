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
                *target = parse_go_duration(&val)
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| format!("{name} must be a positive duration"))?;
            }
        }

        if let Ok(val) = std::env::var("MAX_ACTIVE") {
            o.max_active = val
                .parse()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| "MAX_ACTIVE must be a positive integer".to_string())?;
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
    if input.is_empty() || input.starts_with('-') {
        return None;
    }
    let mut rest = input.strip_prefix('+').unwrap_or(input);
    if rest == "0" {
        return Some(Duration::ZERO);
    }

    let mut total_nanos: u128 = 0;
    while !rest.is_empty() {
        let bytes = rest.as_bytes();
        let (mut i, mut int_part, mut frac_part, mut frac_scale) = (0usize, 0u128, 0u128, 1u128);
        let (mut has_int, mut has_frac) = (false, false);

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
    Some(Duration::new(secs, (total_nanos % 1_000_000_000) as u32))
}

pub fn split_host_port(address: &str) -> Result<(&str, &str), String> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "expected host:port".to_string())?;
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "expected host:port".to_string())?;
        Ok((host, port))
    } else {
        let (host, port) = address
            .rsplit_once(':')
            .ok_or_else(|| "expected host:port".to_string())?;
        if host.contains(':') {
            return Err("expected host:port".to_string());
        }
        Ok((host, port))
    }
}

pub fn parse_port(value: &str) -> Result<u16, String> {
    if value.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = value.parse::<u16>()
        && n > 0
    {
        return Ok(n);
    }
    Err("port must be an integer between 1 and 65535".to_string())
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
    if host.contains(':') && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
        return Err("invalid IPv6 destination".to_string());
    }
    Ok((host.to_string(), parse_port(port)?))
}

pub fn validate_admin_address(address: &str) -> Result<(), String> {
    let (host, _) = parse_authority(address).map_err(|e| format!("ADMIN_ADDR: {e}"))?;
    if !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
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
    if raw.contains('#') || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(
            "URL must not contain control characters, whitespace, or a fragment".to_string(),
        );
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| "expected an absolute URL".to_string())?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && (!allow_https || scheme_lower != "https") {
        return Err("unsupported URL scheme".to_string());
    }

    let (authority_raw, suffix) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path_and_query = if suffix.starts_with('?') {
        format!("/{suffix}")
    } else {
        suffix.to_string()
    };

    if authority_raw.is_empty() || authority_raw.contains('@') || authority_raw.ends_with(':') {
        return Err("invalid URL authority".to_string());
    }

    let default_port = if scheme_lower == "https" { 443 } else { 80 };
    let needs_default_port = if authority_raw.starts_with('[') {
        authority_raw.ends_with(']')
    } else {
        !authority_raw.contains(':')
    };
    let (host, port) = if needs_default_port {
        parse_authority(&format!("{authority_raw}:{default_port}"))?
    } else {
        parse_authority(authority_raw)?
    };

    Ok(ParsedUrl {
        scheme: scheme_lower,
        host,
        port,
        host_header: authority_raw.to_string(),
        path_and_query,
    })
}

pub fn parse_health_url(raw: &str) -> Result<ParsedUrl, String> {
    parse_http_url(raw, true).map_err(|e| {
        format!(
            "HEALTHCHECK_URL must be an absolute HTTP or HTTPS URL without credentials or a fragment: {e}"
        )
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

impl IpPrefix {
    pub fn parse(value: &str) -> Option<Self> {
        let (addr_str, len_str) = value.split_once('/')?;
        if addr_str.contains('%') {
            return None;
        }
        let addr: IpAddr = addr_str.parse().ok()?;
        let prefix_len: u8 = len_str.parse().ok()?;
        let max_bits = if addr.is_ipv4() { 32 } else { 128 };
        (prefix_len <= max_bits).then_some(Self { addr, prefix_len })
    }

    pub fn masked(self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(v4) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix_len)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        Self {
            addr,
            prefix_len: self.prefix_len,
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                self.prefix_len == 0
                    || ((u32::from(net) ^ u32::from(ip)) >> (32 - self.prefix_len)) == 0
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                self.prefix_len == 0
                    || ((u128::from(net) ^ u128::from(ip)) >> (128 - self.prefix_len)) == 0
            }
            _ => false,
        }
    }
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
        let id = name.strip_suffix(".conf").unwrap_or("");
        if id.is_empty() {
            return Err("configuration filename must have a nonempty profile ID".to_string());
        }
        let file = fs::File::open(&path).map_err(|e| format!("open {name}: {e}"))?;
        let mut config =
            parse_config(std::io::BufReader::new(file)).map_err(|e| format!("{name}: {e}"))?;
        config.id = id.to_string();
        configs.push(config);
    }

    if configs.is_empty() {
        return Err(format!("no .conf files in {}", directory.display()));
    }
    Ok(configs)
}

pub fn parse_config<R: BufRead>(reader: R) -> Result<ProfileConfig, String> {
    let (mut seen_iface, mut seen_peer) = (false, false);
    let mut section = "";

    let mut private_key: Option<String> = None;
    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut keepalive_raw: Option<String> = None;
    let mut listen_port_raw: Option<String> = None;
    let mut mtu_raw: Option<String> = None;
    let (mut raw_addrs, mut raw_dns, mut raw_allowed) = (Vec::new(), Vec::new(), Vec::new());

    fn set_once(
        slot: &mut Option<String>,
        val: &str,
        line: usize,
        name: &str,
    ) -> Result<(), String> {
        if slot.is_some() {
            return Err(format!("line {line}: duplicate directive {name}"));
        }
        *slot = Some(val.to_string());
        Ok(())
    }

    fn push_list(list: &mut Vec<String>, val: &str, line: usize, name: &str) -> Result<(), String> {
        for item in val.split(',').map(str::trim) {
            if item.is_empty() {
                return Err(format!("line {line}: empty item in {name}"));
            }
            list.push(item.to_string());
        }
        Ok(())
    }

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let raw_line = line_res.map_err(|e| format!("read configuration: {e}"))?;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') {
            match line {
                "[Interface]" if !seen_iface => {
                    seen_iface = true;
                    section = "Interface";
                }
                "[Peer]" if !seen_peer => {
                    seen_peer = true;
                    section = "Peer";
                }
                "[Interface]" => {
                    return Err(format!("line {line_no}: repeated Interface section"));
                }
                "[Peer]" => {
                    return Err(format!("line {line_no}: repeated Peer section"));
                }
                _ => return Err(format!("line {line_no}: unsupported section")),
            }
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "line {line_no}: expected a nonempty key=value inside a section"
            ));
        };
        let (key, val) = (k.trim(), v.trim());
        if val.is_empty() || section.is_empty() {
            return Err(format!(
                "line {line_no}: expected a nonempty key=value inside a section"
            ));
        }

        match (section, key) {
            ("Interface", "PrivateKey") => {
                set_once(&mut private_key, val, line_no, "Interface.PrivateKey")?
            }
            ("Interface", "Address") => {
                push_list(&mut raw_addrs, val, line_no, "Interface.Address")?
            }
            ("Interface", "DNS") => push_list(&mut raw_dns, val, line_no, "Interface.DNS")?,
            ("Interface", "MTU") => set_once(&mut mtu_raw, val, line_no, "Interface.MTU")?,
            ("Interface", "ListenPort") => {
                set_once(&mut listen_port_raw, val, line_no, "Interface.ListenPort")?
            }
            ("Peer", "PublicKey") => set_once(&mut public_key, val, line_no, "Peer.PublicKey")?,
            ("Peer", "PresharedKey") => {
                set_once(&mut preshared_key, val, line_no, "Peer.PresharedKey")?
            }
            ("Peer", "AllowedIPs") => push_list(&mut raw_allowed, val, line_no, "Peer.AllowedIPs")?,
            ("Peer", "Endpoint") => set_once(&mut endpoint, val, line_no, "Peer.Endpoint")?,
            ("Peer", "PersistentKeepalive") => {
                set_once(&mut keepalive_raw, val, line_no, "Peer.PersistentKeepalive")?
            }
            _ => {
                return Err(format!(
                    "line {line_no}: unsupported directive {section}.{key}"
                ));
            }
        }
    }

    if !seen_iface || !seen_peer {
        return Err("exactly one Interface and one Peer section are required".to_string());
    }

    let private_key = decode_key(
        "Interface.PrivateKey",
        private_key
            .as_deref()
            .ok_or("missing Interface.PrivateKey")?,
    )?;
    if raw_addrs.is_empty() {
        return Err("missing Interface.Address".to_string());
    }
    if raw_dns.is_empty() {
        return Err("missing Interface.DNS".to_string());
    }
    let public_key = decode_key(
        "Peer.PublicKey",
        public_key.as_deref().ok_or("missing Peer.PublicKey")?,
    )?;
    if raw_allowed.is_empty() {
        return Err("missing Peer.AllowedIPs".to_string());
    }
    let endpoint = endpoint.ok_or("missing Peer.Endpoint")?;
    let preshared_key = preshared_key
        .as_deref()
        .map(|s| decode_key("Peer.PresharedKey", s))
        .transpose()?;

    let mut addresses = Vec::with_capacity(raw_addrs.len());
    let (mut has_ipv4, mut has_ipv6) = (false, false);
    for value in &raw_addrs {
        let prefix = IpPrefix::parse(value).ok_or("invalid Interface.Address")?;
        if is_ipv4_mapped(prefix.addr) || prefix.addr.is_unspecified() || prefix.addr.is_multicast()
        {
            return Err("invalid Interface.Address".to_string());
        }
        addresses.push(prefix.addr);
        has_ipv4 |= prefix.addr.is_ipv4();
        has_ipv6 |= prefix.addr.is_ipv6();
    }

    let mut allowed_ips = Vec::with_capacity(raw_allowed.len());
    let (mut full_ipv4, mut full_ipv6) = (false, false);
    for value in &raw_allowed {
        let prefix = IpPrefix::parse(value).ok_or("invalid Peer.AllowedIPs")?;
        if is_ipv4_mapped(prefix.addr) {
            return Err("invalid Peer.AllowedIPs".to_string());
        }
        let masked = prefix.masked();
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

    let mut dns = Vec::with_capacity(raw_dns.len());
    for value in &raw_dns {
        let addr: IpAddr = (!value.contains('%'))
            .then(|| value.parse().ok())
            .flatten()
            .filter(|a: &IpAddr| !a.is_unspecified() && !a.is_multicast() && !is_ipv4_mapped(*a))
            .ok_or("Interface.DNS entries must be unscoped unicast IP addresses")?;
        if addr.is_ipv6() && !ipv6 {
            return Err("an IPv6 DNS server requires an IPv6 address and ::/0".to_string());
        }
        dns.push(addr);
    }

    let (endpoint_host, endpoint_port) =
        parse_authority(&endpoint).map_err(|e| format!("Peer.Endpoint: {e}"))?;

    let keepalive = keepalive_raw
        .as_deref()
        .map(|s| {
            s.parse::<u16>()
                .map_err(|_| "PersistentKeepalive must be between 0 and 65535".to_string())
        })
        .transpose()?
        .unwrap_or(0);

    if let Some(lp) = listen_port_raw.as_deref()
        && lp.parse::<u16>().ok() != Some(0)
    {
        return Err(
            "only ListenPort = 0 is supported; local ports are allocated automatically".to_string(),
        );
    }

    let mtu = mtu_raw
        .as_deref()
        .map(|s| {
            s.parse::<u16>()
                .ok()
                .filter(|&n| n >= 576)
                .ok_or_else(|| "MTU must be between 576 and 65535".to_string())
        })
        .transpose()?
        .unwrap_or(1420);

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
    BASE64
        .decode(raw)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{field} must be a base64-encoded 32-byte key"))
}

fn is_ipv4_mapped(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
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
