// * ./src/dns.rs
//
// Pure decision logic for the DNS page (encrypted DNS / DNS-over-TLS).
// No GTK, no D-Bus: everything here is plain data so it can be unit tested.
//
// How it works at runtime: the choice is mapped to NetworkManager connection
// properties (`ipv4.dns`, `ipv6.dns`, `ipv4.ignore-auto-dns`,
// `ipv6.ignore-auto-dns`, `connection.dns-over-tls`). NetworkManager only
// forwards `dns-over-tls` to the resolver when it uses systemd-resolved
// (`DnsManager.Mode == "systemd-resolved"`), see `mode_supports_dot`.
// With any other DNS mode the settings are stored but have no effect, so
// the UI must say so instead of pretending the lookups are encrypted.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// `connection.dns-over-tls` values as defined by NetworkManager
/// (-1 = default / unset, 0 = no, 1 = opportunistic, 2 = yes/strict).
pub const DOT_OPPORTUNISTIC: i32 = 1;
pub const DOT_STRICT: i32 = 2;

pub const KEY_V4_DNS: &str = "ipv4.dns";
pub const KEY_V6_DNS: &str = "ipv6.dns";
pub const KEY_V4_IGNORE_AUTO: &str = "ipv4.ignore-auto-dns";
pub const KEY_V6_IGNORE_AUTO: &str = "ipv6.ignore-auto-dns";
pub const KEY_DOT: &str = "connection.dns-over-tls";

/// All keys this module ever touches, in a stable order.
pub const ALL_KEYS: [&str; 5] = [KEY_V4_DNS, KEY_V6_DNS, KEY_V4_IGNORE_AUTO, KEY_V6_IGNORE_AUTO, KEY_DOT];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Provider {
    Cloudflare,
    Quad9,
    Google,
    Custom,
}

pub struct ProviderInfo {
    pub provider: Provider,
    pub name: &'static str,
    pub servers: &'static [&'static str],
}

/// Preset table (Custom has no fixed servers and is not listed).
pub const PROVIDERS: [ProviderInfo; 3] = [
    ProviderInfo {
        provider: Provider::Cloudflare,
        name: "Cloudflare",
        servers: &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
    },
    ProviderInfo {
        provider: Provider::Quad9,
        name: "Quad9",
        servers: &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    },
    ProviderInfo {
        provider: Provider::Google,
        name: "Google",
        servers: &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
    },
];

pub fn provider_info(provider: Provider) -> Option<&'static ProviderInfo> {
    PROVIDERS.iter().find(|p| p.provider == provider)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Use TLS when the server supports it, otherwise fall back to plain DNS.
    Opportunistic,
    /// Only encrypted. If it fails there is no name resolution.
    Strict,
}

impl Mode {
    pub fn dot_value(self) -> i32 {
        match self {
            Mode::Opportunistic => DOT_OPPORTUNISTIC,
            Mode::Strict => DOT_STRICT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Servers from the router, no encryption (NetworkManager defaults).
    Automatic,
    Encrypted { provider: Provider, mode: Mode, custom_servers: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// Contains the offending token.
    InvalidAddress(String),
    /// Custom provider (or strict mode) without any server.
    NoServers,
}

/// Property values in the shape the UI/pure layer needs. The D-Bus layer
/// converts to/from the wire types (`au`, `aay`, `b`, `i`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Strs(Vec<String>),
    Bool(bool),
    Int(i32),
}

/// Current NM values keyed `section.key`, e.g. `ipv4.dns`.
pub type Props = HashMap<String, Val>;

/// One property write. `value == None` removes the key (= NM default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: &'static str,
    pub value: Option<Val>,
}

/// Parse a user supplied list of servers (separated by whitespace, comma or
/// semicolon). Only IPv4/IPv6 literals are accepted; unspecified, loopback
/// and multicast addresses are rejected. Duplicates are dropped, order kept.
pub fn parse_servers(text: &str) -> Result<Vec<String>, DnsError> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|t| !t.is_empty()) {
        let ip: IpAddr = token.parse().map_err(|_| DnsError::InvalidAddress(token.to_string()))?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(DnsError::InvalidAddress(token.to_string()));
        }
        if let IpAddr::V4(v4) = ip {
            if v4.is_broadcast() {
                return Err(DnsError::InvalidAddress(token.to_string()));
            }
        }
        let normalized = ip.to_string();
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn split_families(servers: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for s in servers {
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => v4.push(s.clone()),
            Ok(IpAddr::V6(_)) => v6.push(s.clone()),
            Err(_) => {}
        }
    }
    (v4, v6)
}

/// Servers a choice resolves to (preset table or validated custom list).
pub fn servers_for(provider: Provider, custom_servers: &[String]) -> Result<Vec<String>, DnsError> {
    match provider_info(provider) {
        Some(info) => Ok(info.servers.iter().map(|s| s.to_string()).collect()),
        None => {
            let validated = parse_servers(&custom_servers.join(" "))?;
            if validated.is_empty() {
                Err(DnsError::NoServers)
            } else {
                Ok(validated)
            }
        }
    }
}

/// Properties removed to get back to "automatic" (NM defaults).
pub fn reset_changes() -> Vec<Change> {
    ALL_KEYS.iter().map(|key| Change { key, value: None }).collect()
}

/// Map a choice to the full set of property writes. Always returns every
/// key in `ALL_KEYS` so no stale value of an earlier choice survives.
/// Encrypted choices never produce an empty server list.
pub fn build_changes(choice: &Choice) -> Result<Vec<Change>, DnsError> {
    match choice {
        Choice::Automatic => Ok(reset_changes()),
        Choice::Encrypted { provider, mode, custom_servers } => {
            let servers = servers_for(*provider, custom_servers)?;
            let (v4, v6) = split_families(&servers);
            if v4.is_empty() && v6.is_empty() {
                return Err(DnsError::NoServers);
            }
            // Ignore the router's servers for a family only if we set our own for
            // it; otherwise a v6-only custom list would kill IPv4 name resolution.
            let ignore4 = !v4.is_empty();
            let ignore6 = !v6.is_empty();
            // Strict mode with the router's (unencrypted) servers as the only
            // choice for a family would just fail; keep the router's servers
            // out of it entirely when strict.
            let (ignore4, ignore6) = if *mode == Mode::Strict { (true, true) } else { (ignore4, ignore6) };
            Ok(vec![
                Change { key: KEY_V4_DNS, value: Some(Val::Strs(v4)) },
                Change { key: KEY_V6_DNS, value: Some(Val::Strs(v6)) },
                Change { key: KEY_V4_IGNORE_AUTO, value: Some(Val::Bool(ignore4)) },
                Change { key: KEY_V6_IGNORE_AUTO, value: Some(Val::Bool(ignore6)) },
                Change { key: KEY_DOT, value: Some(Val::Int(mode.dot_value())) },
            ])
        }
    }
}

/// Apply changes to a props map (used by tests and to preview state).
pub fn apply_changes(props: &mut Props, changes: &[Change]) {
    for c in changes {
        match &c.value {
            Some(v) => {
                props.insert(c.key.to_string(), v.clone());
            }
            None => {
                props.remove(c.key);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Router servers, no encryption configured.
    Automatic,
    Encrypted { provider: Provider, mode: Mode, servers: Vec<String> },
    /// Own servers set, but DNS-over-TLS not requested.
    PlainCustom { servers: Vec<String> },
}

fn strs(props: &Props, key: &str) -> Vec<String> {
    match props.get(key) {
        Some(Val::Strs(v)) => v.clone(),
        _ => Vec::new(),
    }
}

/// Detect the current state from a properties map read back from NM.
pub fn detect_state(props: &Props) -> State {
    let mut servers = strs(props, KEY_V4_DNS);
    servers.extend(strs(props, KEY_V6_DNS));
    let dot = match props.get(KEY_DOT) {
        Some(Val::Int(i)) => *i,
        _ => -1,
    };
    let mode = match dot {
        DOT_OPPORTUNISTIC => Some(Mode::Opportunistic),
        DOT_STRICT => Some(Mode::Strict),
        _ => None,
    };
    match (mode, servers.is_empty()) {
        (Some(mode), false) => {
            let set: BTreeSet<&str> = servers.iter().map(String::as_str).collect();
            let provider = PROVIDERS
                .iter()
                .find(|p| p.servers.iter().copied().collect::<BTreeSet<&str>>() == set)
                .map(|p| p.provider)
                .unwrap_or(Provider::Custom);
            State::Encrypted { provider, mode, servers }
        }
        // DoT requested but no servers: the router's servers are used, still
        // report it as encrypted-opportunistic-ish custom so the UI is honest.
        (Some(_), true) => State::Automatic,
        (None, false) => State::PlainCustom { servers },
        (None, true) => State::Automatic,
    }
}

/// `DnsManager.Mode` values for which `connection.dns-over-tls` is honoured.
pub fn mode_supports_dot(dns_mode: &str) -> bool {
    dns_mode == "systemd-resolved"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(provider: Provider, mode: Mode, custom: &[&str]) -> Choice {
        Choice::Encrypted { provider, mode, custom_servers: custom.iter().map(|s| s.to_string()).collect() }
    }

    fn props_after(choice: &Choice) -> Props {
        let mut p = Props::new();
        apply_changes(&mut p, &build_changes(choice).unwrap());
        p
    }

    #[test]
    fn provider_table_is_sane() {
        assert_eq!(PROVIDERS.len(), 3);
        let mut all = BTreeSet::new();
        for p in &PROVIDERS {
            assert!(!p.name.is_empty());
            assert!(p.servers.len() >= 2, "{} needs a fallback", p.name);
            let mut has_v4 = false;
            for s in p.servers {
                let ip: IpAddr = s.parse().unwrap_or_else(|_| panic!("bad literal {s}"));
                has_v4 |= ip.is_ipv4();
                assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
                assert!(all.insert(*s), "duplicate server {s}");
            }
            assert!(has_v4);
            assert_eq!(parse_servers(&p.servers.join(" ")).unwrap().len(), p.servers.len());
        }
        assert!(provider_info(Provider::Custom).is_none());
        let cf = provider_info(Provider::Cloudflare).unwrap();
        assert!(cf.servers.contains(&"1.1.1.1") && cf.servers.contains(&"1.0.0.1") && cf.servers.contains(&"2606:4700:4700::1111"));
        let q = provider_info(Provider::Quad9).unwrap();
        assert!(q.servers.contains(&"9.9.9.9") && q.servers.contains(&"149.112.112.112") && q.servers.contains(&"2620:fe::fe"));
        let g = provider_info(Provider::Google).unwrap();
        assert!(g.servers.contains(&"8.8.8.8") && g.servers.contains(&"8.8.4.4"));
    }

    #[test]
    fn only_valid_ip_literals_accepted() {
        assert_eq!(parse_servers("1.1.1.1, 9.9.9.9;2620:fe::fe  1.1.1.1").unwrap(), vec!["1.1.1.1", "9.9.9.9", "2620:fe::fe"]);
        assert_eq!(parse_servers("").unwrap(), Vec::<String>::new());
        for bad in ["dns.google", "1.1.1", "256.1.1.1", "1.1.1.1/24", "1.1.1.1:53", "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1", "ff02::1", "255.255.255.255", "https://1.1.1.1", "fe80::1%eth0"] {
            assert_eq!(parse_servers(bad), Err(DnsError::InvalidAddress(bad.to_string())), "{bad}");
        }
        assert!(parse_servers("1.1.1.1 evil").is_err());
    }

    #[test]
    fn preset_maps_to_property_set() {
        let p = props_after(&enc(Provider::Cloudflare, Mode::Opportunistic, &[]));
        assert_eq!(p[KEY_V4_DNS], Val::Strs(vec!["1.1.1.1".into(), "1.0.0.1".into()]));
        assert_eq!(p[KEY_V6_DNS], Val::Strs(vec!["2606:4700:4700::1111".into(), "2606:4700:4700::1001".into()]));
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(true));
        assert_eq!(p[KEY_V6_IGNORE_AUTO], Val::Bool(true));
        assert_eq!(p[KEY_DOT], Val::Int(1));
        let s = props_after(&enc(Provider::Quad9, Mode::Strict, &[]));
        assert_eq!(s[KEY_DOT], Val::Int(2));
    }

    #[test]
    fn strict_never_leaves_empty_server_list() {
        for provider in [Provider::Cloudflare, Provider::Quad9, Provider::Google] {
            let p = props_after(&enc(provider, Mode::Strict, &[]));
            let n = strs(&p, KEY_V4_DNS).len() + strs(&p, KEY_V6_DNS).len();
            assert!(n >= 2);
            assert_eq!(p[KEY_DOT], Val::Int(2));
        }
        assert_eq!(build_changes(&enc(Provider::Custom, Mode::Strict, &[])), Err(DnsError::NoServers));
        assert_eq!(build_changes(&enc(Provider::Custom, Mode::Opportunistic, &[])), Err(DnsError::NoServers));
        assert!(matches!(build_changes(&enc(Provider::Custom, Mode::Strict, &["nope"])), Err(DnsError::InvalidAddress(_))));
        // custom v6-only strict: still non-empty and ignores router servers
        let p = props_after(&enc(Provider::Custom, Mode::Strict, &["2620:fe::fe"]));
        assert_eq!(p[KEY_V6_DNS], Val::Strs(vec!["2620:fe::fe".into()]));
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(true));
    }

    #[test]
    fn opportunistic_custom_v6_only_keeps_router_v4() {
        let p = props_after(&enc(Provider::Custom, Mode::Opportunistic, &["2620:fe::fe"]));
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(false));
        assert_eq!(p[KEY_V6_IGNORE_AUTO], Val::Bool(true));
    }

    #[test]
    fn reset_restores_defaults() {
        let mut p = props_after(&enc(Provider::Google, Mode::Strict, &[]));
        apply_changes(&mut p, &reset_changes());
        assert!(p.is_empty());
        assert_eq!(detect_state(&p), State::Automatic);
        let mut p2 = props_after(&enc(Provider::Cloudflare, Mode::Opportunistic, &[]));
        apply_changes(&mut p2, &build_changes(&Choice::Automatic).unwrap());
        assert!(p2.is_empty());
        assert_eq!(reset_changes().len(), ALL_KEYS.len());
        assert!(reset_changes().iter().all(|c| c.value.is_none()));
    }

    #[test]
    fn detection_round_trips() {
        for provider in [Provider::Cloudflare, Provider::Quad9, Provider::Google] {
            for mode in [Mode::Opportunistic, Mode::Strict] {
                match detect_state(&props_after(&enc(provider, mode, &[]))) {
                    State::Encrypted { provider: p, mode: m, servers } => {
                        assert_eq!((p, m), (provider, mode));
                        assert!(!servers.is_empty());
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        match detect_state(&props_after(&enc(Provider::Custom, Mode::Strict, &["10.0.0.53", "2001:db8::53"]))) {
            State::Encrypted { provider: Provider::Custom, mode: Mode::Strict, servers } => assert_eq!(servers.len(), 2),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn detection_of_foreign_configs() {
        let mut p = Props::new();
        p.insert(KEY_V4_DNS.into(), Val::Strs(vec!["10.0.0.1".into()]));
        p.insert(KEY_V4_IGNORE_AUTO.into(), Val::Bool(true));
        assert_eq!(detect_state(&p), State::PlainCustom { servers: vec!["10.0.0.1".into()] });
        // explicit "no" (0) and default (-1) are not encrypted
        p.insert(KEY_DOT.into(), Val::Int(0));
        assert!(matches!(detect_state(&p), State::PlainCustom { .. }));
        p.insert(KEY_DOT.into(), Val::Int(-1));
        assert!(matches!(detect_state(&p), State::PlainCustom { .. }));
        // DoT without own servers uses the router's servers: not claimed as a provider
        let mut q = Props::new();
        q.insert(KEY_DOT.into(), Val::Int(2));
        assert_eq!(detect_state(&q), State::Automatic);
        // provider match is order-insensitive
        let mut r = Props::new();
        r.insert(KEY_V4_DNS.into(), Val::Strs(vec!["8.8.4.4".into(), "8.8.8.8".into()]));
        r.insert(KEY_V6_DNS.into(), Val::Strs(vec!["2001:4860:4860::8844".into(), "2001:4860:4860::8888".into()]));
        r.insert(KEY_DOT.into(), Val::Int(1));
        assert!(matches!(detect_state(&r), State::Encrypted { provider: Provider::Google, mode: Mode::Opportunistic, .. }));
    }

    #[test]
    fn resolved_detection() {
        assert!(mode_supports_dot("systemd-resolved"));
        for m in ["dnsmasq", "default", "none", "", "unbound"] {
            assert!(!mode_supports_dot(m));
        }
    }
}
