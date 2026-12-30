// * ./src/dns.rs
//
// Pure decision logic for the DNS / network privacy page.
// No GTK, no D-Bus: everything here is plain data so it can be unit tested
// (`cargo test dns`, or `rustc --test src/dns.rs`).
//
// How it works at runtime: a choice is mapped to NetworkManager connection
// properties (`ipv4.dns[-data]`, `ipv6.dns[-data]`, `ipv4/6.ignore-auto-dns`,
// `connection.dns-over-tls`, ...). NetworkManager only forwards
// `dns-over-tls` to the resolver when it uses systemd-resolved
// (`DnsManager.Mode == "systemd-resolved"`), see `mode_supports_dot`.
// With any other DNS mode the settings are stored but have no effect, so the
// UI says so instead of pretending the lookups are encrypted.
//
// TLS server names: NetworkManager >= 1.42 accepts `address#servername`
// entries in `ipv4.dns-data` / `ipv6.dns-data` (NEWS of 1.42: "Allow
// specifying vhost name (SNI) for a manually DNS-over-TLS server"). Older
// versions only know `ipv4.dns` / `ipv6.dns` (plain addresses). Strict mode
// is only offered when server names are supported (`nm_supports_server_names`).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// `connection.dns-over-tls` values as defined by NetworkManager
/// (-1 = default / unset, 0 = no, 1 = opportunistic, 2 = yes/strict).
pub const DOT_OPPORTUNISTIC: i32 = 1;
pub const DOT_STRICT: i32 = 2;

pub const KEY_V4_DNS: &str = "ipv4.dns";
pub const KEY_V6_DNS: &str = "ipv6.dns";
pub const KEY_V4_DNS_DATA: &str = "ipv4.dns-data";
pub const KEY_V6_DNS_DATA: &str = "ipv6.dns-data";
pub const KEY_V4_IGNORE_AUTO: &str = "ipv4.ignore-auto-dns";
pub const KEY_V6_IGNORE_AUTO: &str = "ipv6.ignore-auto-dns";
pub const KEY_DOT: &str = "connection.dns-over-tls";
pub const KEY_WIFI_MAC: &str = "802-11-wireless.cloned-mac-address";
pub const KEY_ETH_MAC: &str = "802-3-ethernet.cloned-mac-address";
pub const KEY_IP6_PRIVACY: &str = "ipv6.ip6-privacy";
pub const KEY_V4_HOSTNAME: &str = "ipv4.dhcp-send-hostname";
pub const KEY_V6_HOSTNAME: &str = "ipv6.dhcp-send-hostname";
pub const KEY_LLMNR: &str = "connection.llmnr";
pub const KEY_MDNS: &str = "connection.mdns";

/// DNS keys this module touches; resetting removes all of them.
pub const DNS_KEYS: [&str; 7] = [
    KEY_V4_DNS,
    KEY_V6_DNS,
    KEY_V4_DNS_DATA,
    KEY_V6_DNS_DATA,
    KEY_V4_IGNORE_AUTO,
    KEY_V6_IGNORE_AUTO,
    KEY_DOT,
];

// ---------------------------------------------------------------- providers

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Recommended,
    Other,
}

/// Tags shown on provider rows. `NoLogging` means "the provider states it",
/// never a guarantee (see `tag_label`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    FiltersAds,
    BlocksMalware,
    FamilyFilter,
    NoFiltering,
    NoLogging,
    Dnssec,
    Switzerland,
    Sweden,
    Eu,
    Usa,
}

/// English tr() key of a tag label.
pub fn tag_label(tag: Tag) -> &'static str {
    match tag {
        Tag::FiltersAds => "Filters ads",
        Tag::BlocksMalware => "Blocks malware",
        Tag::FamilyFilter => "Family filter",
        Tag::NoFiltering => "No filtering",
        Tag::NoLogging => "No logging (provider states)",
        Tag::Dnssec => "DNSSEC",
        Tag::Switzerland => "Located in Switzerland",
        Tag::Sweden => "Located in Sweden",
        Tag::Eu => "Located in the EU",
        Tag::Usa => "Located in the USA",
    }
}

pub const ALL_TAGS: [Tag; 10] = [
    Tag::FiltersAds,
    Tag::BlocksMalware,
    Tag::FamilyFilter,
    Tag::NoFiltering,
    Tag::NoLogging,
    Tag::Dnssec,
    Tag::Switzerland,
    Tag::Sweden,
    Tag::Eu,
    Tag::Usa,
];

pub struct ProviderInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub group: Group,
    pub v4: &'static [&'static str],
    pub v6: &'static [&'static str],
    /// TLS server name (SNI / certificate name) for DNS-over-TLS.
    pub tls_name: &'static str,
    pub tags: &'static [Tag],
    /// English description; also the tr() key (German lives in desktop.rs).
    pub desc: &'static str,
}

impl ProviderInfo {
    pub fn addresses(&self) -> impl Iterator<Item = &'static str> {
        self.v4.iter().chain(self.v6.iter()).copied()
    }
}

pub const CUSTOM_ID: &str = "custom";
pub const AUTOMATIC_ID: &str = "auto";
/// Not a provider with fixed addresses: needs the user's own config ID.
pub const NEXTDNS_ID: &str = "nextdns";

/// Provider table, recommended group first. Only values that are well known
/// and published by the providers are listed; anything uncertain is left out.
pub const PROVIDERS: &[ProviderInfo] = &[
    ProviderInfo {
        id: "quad9", name: "Quad9", group: Group::Recommended,
        v4: &["9.9.9.9", "149.112.112.112"], v6: &["2620:fe::fe", "2620:fe::9"],
        tls_name: "dns.quad9.net",
        tags: &[Tag::BlocksMalware, Tag::Dnssec, Tag::NoLogging, Tag::Switzerland],
        desc: "Blocks known malicious domains and validates DNSSEC. Run by a Swiss non-profit foundation. Filtering can wrongly block a harmless site.",
    },
    ProviderInfo {
        id: "quad9-unfiltered", name: "Quad9 (no filtering)", group: Group::Recommended,
        v4: &["9.9.9.10", "149.112.112.10"], v6: &["2620:fe::10", "2620:fe::fe:10"],
        tls_name: "dns10.quad9.net",
        tags: &[Tag::NoFiltering, Tag::NoLogging, Tag::Switzerland],
        desc: "Quad9 without malware blocking and without DNSSEC validation. Use it if the filtered variant blocks something you need.",
    },
    ProviderInfo {
        id: "mullvad", name: "Mullvad DNS", group: Group::Recommended,
        v4: &["194.242.2.2"], v6: &["2a07:e340::2"],
        tls_name: "dns.mullvad.net",
        tags: &[Tag::NoFiltering, Tag::NoLogging, Tag::Sweden],
        desc: "Run by the VPN company Mullvad, which states that it does not log DNS requests. No filtering.",
    },
    ProviderInfo {
        id: "mullvad-adblock", name: "Mullvad DNS (ad blocking)", group: Group::Recommended,
        v4: &["194.242.2.3"], v6: &["2a07:e340::3"],
        tls_name: "adblock.dns.mullvad.net",
        tags: &[Tag::FiltersAds, Tag::NoLogging, Tag::Sweden],
        desc: "Mullvad DNS with a blocklist for ads and trackers. Blocklists can break some sites.",
    },
    ProviderInfo {
        id: "dns0", name: "DNS0.eu", group: Group::Recommended,
        v4: &["193.110.81.0", "185.253.5.0"], v6: &["2a0f:fc80::", "2a0f:fc81::"],
        tls_name: "dns0.eu",
        tags: &[Tag::Eu],
        desc: "European public resolver run by a non-profit under EU data protection law. Check its privacy policy for what it stores.",
    },
    ProviderInfo {
        id: "adguard", name: "AdGuard DNS", group: Group::Recommended,
        v4: &["94.140.14.14", "94.140.15.15"], v6: &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        tls_name: "dns.adguard-dns.com",
        tags: &[Tag::FiltersAds],
        desc: "Blocks ads, trackers and known malicious domains for every app on this PC. Filtering can break some sites.",
    },
    ProviderInfo {
        id: "adguard-unfiltered", name: "AdGuard DNS (no filtering)", group: Group::Other,
        v4: &["94.140.14.140", "94.140.14.141"], v6: &["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        tls_name: "unfiltered.adguard-dns.com",
        tags: &[Tag::NoFiltering],
        desc: "AdGuard resolver without any blocking.",
    },
    ProviderInfo {
        id: "adguard-family", name: "AdGuard DNS (family)", group: Group::Other,
        v4: &["94.140.14.15", "94.140.15.16"], v6: &["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        tls_name: "family.adguard-dns.com",
        tags: &[Tag::FiltersAds, Tag::FamilyFilter],
        desc: "AdGuard with ad blocking plus a filter for adult content and safe search.",
    },
    ProviderInfo {
        id: "cloudflare", name: "Cloudflare 1.1.1.1", group: Group::Other,
        v4: &["1.1.1.1", "1.0.0.1"], v6: &["2606:4700:4700::1111", "2606:4700:4700::1001"],
        tls_name: "one.one.one.one",
        tags: &[Tag::NoFiltering, Tag::Usa],
        desc: "Very fast and widely used. No filtering. Operated by a US company that sees your lookups.",
    },
    ProviderInfo {
        id: "cloudflare-malware", name: "Cloudflare 1.1.1.2 (malware blocking)", group: Group::Other,
        v4: &["1.1.1.2", "1.0.0.2"], v6: &["2606:4700:4700::1112", "2606:4700:4700::1002"],
        tls_name: "security.cloudflare-dns.com",
        tags: &[Tag::BlocksMalware, Tag::Usa],
        desc: "Cloudflare with blocking of known malware and phishing domains.",
    },
    ProviderInfo {
        id: "cloudflare-family", name: "Cloudflare 1.1.1.3 (family)", group: Group::Other,
        v4: &["1.1.1.3", "1.0.0.3"], v6: &["2606:4700:4700::1113", "2606:4700:4700::1003"],
        tls_name: "family.cloudflare-dns.com",
        tags: &[Tag::BlocksMalware, Tag::FamilyFilter, Tag::Usa],
        desc: "Cloudflare with blocking of malware and adult content.",
    },
    ProviderInfo {
        id: "google", name: "Google Public DNS", group: Group::Other,
        v4: &["8.8.8.8", "8.8.4.4"], v6: &["2001:4860:4860::8888", "2001:4860:4860::8844"],
        tls_name: "dns.google",
        tags: &[Tag::NoFiltering, Tag::Dnssec, Tag::Usa],
        desc: "Fast and reliable, validates DNSSEC. Operated by Google, which sees your lookups and keeps logs as described in its privacy policy.",
    },
    ProviderInfo {
        id: "cleanbrowsing-family", name: "CleanBrowsing (family)", group: Group::Other,
        v4: &["185.228.168.168", "185.228.169.168"], v6: &["2a0d:2a00:1::", "2a0d:2a00:2::"],
        tls_name: "family-filter-dns.cleanbrowsing.org",
        tags: &[Tag::FamilyFilter, Tag::BlocksMalware],
        desc: "Filters adult content and enforces safe search, also blocks malicious domains. Meant for family PCs.",
    },
    ProviderInfo {
        id: NEXTDNS_ID, name: "NextDNS", group: Group::Other,
        v4: &[], v6: &[],
        tls_name: "",
        tags: &[Tag::FiltersAds],
        desc: "Configurable filtering. Needs your own free configuration ID: create one at nextdns.io and enter the addresses and DNS-over-TLS name it shows you under Custom.",
    },
];

pub fn provider_info(id: &str) -> Option<&'static ProviderInfo> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// Providers that bring their own fixed addresses (all but NextDNS).
pub fn fixed_providers() -> impl Iterator<Item = &'static ProviderInfo> {
    PROVIDERS.iter().filter(|p| !p.v4.is_empty() || !p.v6.is_empty())
}

// ------------------------------------------------------------ choice → NM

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
    /// `provider` is a table id or `CUSTOM_ID`.
    Encrypted { provider: String, mode: Mode, custom_servers: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// Contains the offending token.
    InvalidAddress(String),
    /// Custom provider (or strict mode) without any server.
    NoServers,
    /// Strict mode needs NetworkManager >= 1.42 (TLS server names).
    StrictNeedsServerNames,
}

/// Property values. The D-Bus layer converts to/from wire types
/// (`au`, `aay`, `as`, `b`, `i`, `s`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Strs(Vec<String>),
    Bool(bool),
    Int(i32),
    Str(String),
}

/// Current NM values keyed `section.key`, e.g. `ipv4.dns`.
pub type Props = HashMap<String, Val>;

/// One property write. `value == None` removes the key (= NM default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub key: &'static str,
    pub value: Option<Val>,
}

/// NetworkManager >= 1.42 understands `address#servername` in `dns-data`.
pub fn nm_supports_server_names(version: &str) -> bool {
    let mut it = version.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty());
    let major: u32 = it.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = it.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor) >= (1, 42)
}

fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Parse a user supplied list of servers (separated by whitespace, comma or
/// semicolon). Each entry is an IPv4/IPv6 literal, optionally followed by
/// `#tls.server.name`. Unspecified, loopback and multicast addresses are
/// rejected. Duplicates are dropped, order kept.
pub fn parse_servers(text: &str) -> Result<Vec<String>, DnsError> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|t| !t.is_empty()) {
        let bad = || DnsError::InvalidAddress(token.to_string());
        let (addr, name) = match token.split_once('#') {
            Some((a, n)) => (a, Some(n)),
            None => (token, None),
        };
        let ip: IpAddr = addr.parse().map_err(|_| bad())?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(bad());
        }
        if let IpAddr::V4(v4) = ip {
            if v4.is_broadcast() {
                return Err(bad());
            }
        }
        let normalized = match name {
            Some(n) if valid_hostname(n) => format!("{ip}#{}", n.to_ascii_lowercase()),
            Some(_) => return Err(bad()),
            None => ip.to_string(),
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// Address part of an entry (`ip#name` → `ip`).
pub fn strip_name(entry: &str) -> &str {
    entry.split_once('#').map(|(a, _)| a).unwrap_or(entry)
}

fn is_v6(entry: &str) -> bool {
    matches!(strip_name(entry).parse::<IpAddr>(), Ok(IpAddr::V6(_)))
}

fn is_v4(entry: &str) -> bool {
    matches!(strip_name(entry).parse::<IpAddr>(), Ok(IpAddr::V4(_)))
}

/// Entries (`ip` or `ip#name`) a choice resolves to.
pub fn servers_for(provider: &str, custom_servers: &[String], with_names: bool) -> Result<Vec<String>, DnsError> {
    match provider_info(provider).filter(|p| !p.v4.is_empty() || !p.v6.is_empty()) {
        Some(info) => Ok(info
            .addresses()
            .map(|a| if with_names { format!("{a}#{}", info.tls_name) } else { a.to_string() })
            .collect()),
        None => {
            let mut validated = parse_servers(&custom_servers.join(" "))?;
            if !with_names {
                validated = validated.iter().map(|s| strip_name(s).to_string()).collect();
            }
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
    DNS_KEYS.iter().map(|key| Change { key, value: None }).collect()
}

/// Map a choice to the full set of DNS property writes. Always returns every
/// key in `DNS_KEYS` so no stale value of an earlier choice survives.
/// Encrypted choices never produce an empty server list.
/// `server_names`: NM >= 1.42 (see `nm_supports_server_names`).
pub fn build_changes(choice: &Choice, server_names: bool) -> Result<Vec<Change>, DnsError> {
    let Choice::Encrypted { provider, mode, custom_servers } = choice else {
        return Ok(reset_changes());
    };
    if *mode == Mode::Strict && !server_names {
        return Err(DnsError::StrictNeedsServerNames);
    }
    let servers = servers_for(provider, custom_servers, server_names)?;
    let v4: Vec<String> = servers.iter().filter(|s| is_v4(s)).cloned().collect();
    let v6: Vec<String> = servers.iter().filter(|s| is_v6(s)).cloned().collect();
    if v4.is_empty() && v6.is_empty() {
        return Err(DnsError::NoServers);
    }
    // Ignore the router's servers for a family only if we set our own for it;
    // otherwise a v6-only custom list would kill IPv4 name resolution.
    // Strict never falls back to the router's plain servers.
    let (ignore4, ignore6) = if *mode == Mode::Strict { (true, true) } else { (!v4.is_empty(), !v6.is_empty()) };
    let (k4, k6, r4, r6) = if server_names {
        (KEY_V4_DNS_DATA, KEY_V6_DNS_DATA, KEY_V4_DNS, KEY_V6_DNS)
    } else {
        (KEY_V4_DNS, KEY_V6_DNS, KEY_V4_DNS_DATA, KEY_V6_DNS_DATA)
    };
    Ok(vec![
        Change { key: k4, value: Some(Val::Strs(v4)) },
        Change { key: k6, value: Some(Val::Strs(v6)) },
        Change { key: r4, value: None },
        Change { key: r6, value: None },
        Change { key: KEY_V4_IGNORE_AUTO, value: Some(Val::Bool(ignore4)) },
        Change { key: KEY_V6_IGNORE_AUTO, value: Some(Val::Bool(ignore6)) },
        Change { key: KEY_DOT, value: Some(Val::Int(mode.dot_value())) },
    ])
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
    /// `provider` is a table id or `CUSTOM_ID`. `servers` are plain addresses.
    Encrypted { provider: String, mode: Mode, servers: Vec<String> },
    /// Own servers set, but DNS-over-TLS not requested.
    PlainCustom { servers: Vec<String> },
}

fn strs(props: &Props, key: &str) -> Vec<String> {
    match props.get(key) {
        Some(Val::Strs(v)) => v.clone(),
        _ => Vec::new(),
    }
}

/// Configured servers as plain addresses; `dns-data` wins over `dns`.
fn configured_servers(props: &Props) -> Vec<String> {
    let mut out = Vec::new();
    for (data, plain) in [(KEY_V4_DNS_DATA, KEY_V4_DNS), (KEY_V6_DNS_DATA, KEY_V6_DNS)] {
        let mut list = strs(props, data);
        if list.is_empty() {
            list = strs(props, plain);
        }
        for s in list {
            let a = strip_name(&s).to_string();
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// Configured entries including `#servername`, v4 first (`dns-data` wins).
pub fn configured_entries(props: &Props) -> Vec<String> {
    let mut out = Vec::new();
    for (data, plain) in [(KEY_V4_DNS_DATA, KEY_V4_DNS), (KEY_V6_DNS_DATA, KEY_V6_DNS)] {
        let mut list = strs(props, data);
        if list.is_empty() {
            list = strs(props, plain);
        }
        out.extend(list);
    }
    out
}

/// Detect the current state from a properties map read back from NM.
pub fn detect_state(props: &Props) -> State {
    let servers = configured_servers(props);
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
            let provider = fixed_providers()
                .find(|p| p.addresses().collect::<BTreeSet<&str>>() == set)
                .map(|p| p.id)
                .unwrap_or(CUSTOM_ID);
            State::Encrypted { provider: provider.to_string(), mode, servers }
        }
        // DoT requested but no own servers: the router's servers are used and
        // we do not claim a provider.
        (Some(_), true) => State::Automatic,
        (None, false) => State::PlainCustom { servers },
        (None, true) => State::Automatic,
    }
}

/// `DnsManager.Mode` values for which `connection.dns-over-tls` is honoured.
pub fn mode_supports_dot(dns_mode: &str) -> bool {
    dns_mode == "systemd-resolved"
}

// ------------------------------------------------------- network privacy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnKind {
    Wifi,
    Wired,
}

/// Keep = leave the profile untouched (the safe default), Enable = set the
/// privacy value, Disable = remove it again (back to NM defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    Keep,
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacChoice {
    Keep,
    /// Remove the property (NetworkManager default).
    Default,
    /// The hardware address.
    Permanent,
    /// Stable per network, different between networks.
    Stable,
    /// New random address on every connection.
    Random,
}

impl MacChoice {
    fn nm_value(self) -> Option<&'static str> {
        match self {
            MacChoice::Permanent => Some("permanent"),
            MacChoice::Stable => Some("stable"),
            MacChoice::Random => Some("random"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyOptions {
    pub wifi_mac: MacChoice,
    pub eth_mac: MacChoice,
    /// ipv6.ip6-privacy = 2 (prefer temporary addresses).
    pub ipv6_privacy: Tri,
    /// ipv4/ipv6.dhcp-send-hostname = false.
    pub hide_hostname: Tri,
    /// connection.llmnr = 0 and connection.mdns = 0.
    pub local_discovery_off: Tri,
}

impl PrivacyOptions {
    pub const KEEP: PrivacyOptions = PrivacyOptions {
        wifi_mac: MacChoice::Keep,
        eth_mac: MacChoice::Keep,
        ipv6_privacy: Tri::Keep,
        hide_hostname: Tri::Keep,
        local_discovery_off: Tri::Keep,
    };
}

fn tri_changes(tri: Tri, set: &[(&'static str, Val)]) -> Vec<Change> {
    match tri {
        Tri::Keep => Vec::new(),
        Tri::Enable => set.iter().map(|(k, v)| Change { key: k, value: Some(v.clone()) }).collect(),
        Tri::Disable => set.iter().map(|(k, _)| Change { key: k, value: None }).collect(),
    }
}

/// Property writes for the privacy options of one connection. The MAC option
/// of the other connection type is ignored. `Keep` produces no write.
pub fn build_privacy_changes(opts: &PrivacyOptions, kind: ConnKind) -> Vec<Change> {
    let mut out = Vec::new();
    let (mac, key) = match kind {
        ConnKind::Wifi => (opts.wifi_mac, KEY_WIFI_MAC),
        ConnKind::Wired => (opts.eth_mac, KEY_ETH_MAC),
    };
    match mac {
        MacChoice::Keep => {}
        MacChoice::Default => out.push(Change { key, value: None }),
        other => out.push(Change { key, value: other.nm_value().map(|v| Val::Str(v.to_string())) }),
    }
    out.extend(tri_changes(opts.ipv6_privacy, &[(KEY_IP6_PRIVACY, Val::Int(2))]));
    out.extend(tri_changes(
        opts.hide_hostname,
        &[(KEY_V4_HOSTNAME, Val::Bool(false)), (KEY_V6_HOSTNAME, Val::Bool(false))],
    ));
    out.extend(tri_changes(opts.local_discovery_off, &[(KEY_LLMNR, Val::Int(0)), (KEY_MDNS, Val::Int(0))]));
    out
}

/// Current privacy state of a connection (for initialising the UI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyState {
    pub mac: MacChoice,
    pub ipv6_privacy: bool,
    pub hide_hostname: bool,
    pub local_discovery_off: bool,
}

pub fn detect_privacy(props: &Props, kind: ConnKind) -> PrivacyState {
    let mac_key = if kind == ConnKind::Wifi { KEY_WIFI_MAC } else { KEY_ETH_MAC };
    let mac = match props.get(mac_key) {
        Some(Val::Str(s)) if s == "random" => MacChoice::Random,
        Some(Val::Str(s)) if s == "stable" => MacChoice::Stable,
        Some(Val::Str(s)) if s == "permanent" => MacChoice::Permanent,
        _ => MacChoice::Default,
    };
    let is = |key: &str, v: Val| props.get(key) == Some(&v);
    PrivacyState {
        mac,
        ipv6_privacy: is(KEY_IP6_PRIVACY, Val::Int(2)),
        hide_hostname: is(KEY_V4_HOSTNAME, Val::Bool(false)) && is(KEY_V6_HOSTNAME, Val::Bool(false)),
        local_discovery_off: is(KEY_LLMNR, Val::Int(0)) && is(KEY_MDNS, Val::Int(0)),
    }
}

/// One-click "Public network" preset: random MACs, temporary IPv6 addresses,
/// no computer name, LLMNR/mDNS off, encrypted DNS (opportunistic, Quad9).
pub fn public_network_preset() -> (PrivacyOptions, Choice) {
    (
        PrivacyOptions {
            wifi_mac: MacChoice::Random,
            eth_mac: MacChoice::Random,
            ipv6_privacy: Tri::Enable,
            hide_hostname: Tri::Enable,
            local_discovery_off: Tri::Enable,
        },
        Choice::Encrypted { provider: "quad9".into(), mode: Mode::Opportunistic, custom_servers: Vec::new() },
    )
}

// ------------------------------------------------------ resolvectl test

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DotState {
    Off,
    Opportunistic,
    Strict,
    /// Not mentioned for this block (inherits the global setting).
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkDns {
    /// "Global" or the interface name.
    pub name: String,
    pub dot: DotState,
    /// Plain addresses (`#name` stripped).
    pub servers: Vec<String>,
}

fn dot_from_token(token: &str) -> Option<DotState> {
    match token {
        "+DNSOverTLS" | "DNSOverTLS=yes" => Some(DotState::Strict),
        "DNSOverTLS=opportunistic" => Some(DotState::Opportunistic),
        "-DNSOverTLS" | "DNSOverTLS=no" => Some(DotState::Off),
        _ => None,
    }
}

/// Parse the text output of `resolvectl status` (works on all systemd
/// versions that ship resolvectl; `--json` is not available for `status`
/// before systemd 256).
pub fn parse_resolvectl_status(text: &str) -> Vec<LinkDns> {
    let mut out: Vec<LinkDns> = Vec::new();
    let mut last_key = String::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) {
            let name = match line.trim().strip_prefix("Link ") {
                Some(rest) => rest.split_once('(').map(|(_, n)| n.trim_end_matches(')').to_string()).unwrap_or_else(|| rest.to_string()),
                None if line.trim() == "Global" => "Global".to_string(),
                None => continue, // unindented attribute line, not a block header
            };
            out.push(LinkDns { name, dot: DotState::Unknown, servers: Vec::new() });
            last_key.clear();
            continue;
        }
        let Some(cur) = out.last_mut() else { continue };
        let trimmed = line.trim();
        let (key, value) = match trimmed.split_once(": ") {
            Some((k, v)) => (k.trim().to_string(), v.trim()),
            None => match trimmed.strip_suffix(':') {
                Some(k) => (k.trim().to_string(), ""),
                None => (String::new(), trimmed), // continuation line
            },
        };
        let key = if key.is_empty() { last_key.clone() } else { key };
        match key.as_str() {
            "Protocols" | "DNSOverTLS setting" => {
                for token in value.split_whitespace() {
                    if let Some(d) = dot_from_token(token) {
                        cur.dot = d;
                    } else if key == "DNSOverTLS setting" {
                        if let Some(d) = dot_from_token(&format!("DNSOverTLS={token}")) {
                            cur.dot = d;
                        }
                    }
                }
            }
            "DNS Servers" => {
                for token in value.split_whitespace() {
                    let addr = strip_name(token).to_string();
                    if !cur.servers.contains(&addr) {
                        cur.servers.push(addr);
                    }
                }
            }
            _ => {}
        }
        last_key = key;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Good,
    Warn,
    Bad,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    pub level: Level,
    /// English tr() key.
    pub summary: &'static str,
    /// "interface: servers" lines (not translated, data).
    pub detail: String,
}

/// Judge the `resolvectl status` result. `expected` = addresses of the
/// selected provider (empty if none selected). resolved only reports the
/// configured TLS mode, not whether the last query really used TLS, which
/// the summary wording reflects.
pub fn evaluate_status(links: &[LinkDns], expected: &[String]) -> TestResult {
    let global = links.iter().find(|l| l.name == "Global").map(|l| l.dot).unwrap_or(DotState::Unknown);
    let active: Vec<&LinkDns> = links.iter().filter(|l| !l.servers.is_empty()).collect();
    let detail = active.iter().map(|l| format!("{}: {}", l.name, l.servers.join(", "))).collect::<Vec<_>>().join("\n");
    if active.is_empty() {
        return TestResult { level: Level::Bad, summary: "No DNS servers found", detail };
    }
    let effective = |l: &LinkDns| if l.dot == DotState::Unknown { global } else { l.dot };
    let any_off = active.iter().any(|l| matches!(effective(l), DotState::Off | DotState::Unknown));
    let all_strict = active.iter().all(|l| effective(l) == DotState::Strict);
    let used: BTreeSet<&str> = active.iter().flat_map(|l| l.servers.iter().map(String::as_str)).collect();
    let mismatch = !expected.is_empty() && !expected.iter().any(|e| used.contains(e.as_str()));
    let (level, summary) = if any_off {
        (Level::Warn, "DNS lookups are not encrypted")
    } else if mismatch {
        (Level::Warn, "Encrypted DNS is on, but other servers than the selected ones are in use")
    } else if all_strict {
        (Level::Good, "Encrypted DNS is active (strict): lookups go only to the servers below over TLS")
    } else {
        (Level::Good, "Encrypted DNS is enabled (opportunistic): TLS is used when the server supports it")
    };
    TestResult { level, summary, detail }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(provider: &str, mode: Mode, custom: &[&str]) -> Choice {
        Choice::Encrypted { provider: provider.into(), mode, custom_servers: custom.iter().map(|s| s.to_string()).collect() }
    }

    fn props_after(choice: &Choice, names: bool) -> Props {
        let mut p = Props::new();
        apply_changes(&mut p, &build_changes(choice, names).unwrap());
        p
    }

    #[test]
    fn provider_table_is_sane() {
        let mut ids = BTreeSet::new();
        let mut addrs = BTreeSet::new();
        assert!(PROVIDERS.len() >= 12);
        for p in PROVIDERS {
            assert!(ids.insert(p.id), "duplicate id {}", p.id);
            assert!(!p.name.is_empty() && !p.desc.is_empty() && !p.tags.is_empty());
            assert!(p.id != CUSTOM_ID && p.id != AUTOMATIC_ID);
            if p.id == NEXTDNS_ID {
                assert!(p.v4.is_empty() && p.v6.is_empty());
                continue;
            }
            assert!(p.v4.len() >= 1 && !p.v6.is_empty(), "{} needs v4 and v6", p.id);
            assert!(valid_hostname(p.tls_name), "bad TLS name for {}", p.id);
            for a in p.addresses() {
                let ip: IpAddr = a.parse().unwrap_or_else(|_| panic!("bad literal {a}"));
                assert!(!ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(), "{a}");
                assert!(addrs.insert(a), "duplicate address {a}");
            }
            assert!(p.v4.iter().all(|a| a.parse::<std::net::Ipv4Addr>().is_ok()));
            assert!(p.v6.iter().all(|a| a.parse::<std::net::Ipv6Addr>().is_ok()));
        }
        // recommended group comes first, as a block
        let first_other = PROVIDERS.iter().position(|p| p.group == Group::Other).unwrap();
        assert!(PROVIDERS[first_other..].iter().all(|p| p.group == Group::Other));
        let rec: Vec<&str> = PROVIDERS[..first_other].iter().map(|p| p.id).collect();
        for need in ["quad9", "mullvad", "dns0", "adguard"] {
            assert!(rec.contains(&need), "{need} not recommended");
        }
        for need in ["cloudflare", "cloudflare-malware", "cloudflare-family", "google", "quad9-unfiltered", "adguard-unfiltered", "adguard-family", "mullvad-adblock", "cleanbrowsing-family", "nextdns"] {
            assert!(provider_info(need).is_some(), "{need} missing");
        }
        let cf = provider_info("cloudflare").unwrap();
        assert!(cf.v4.contains(&"1.1.1.1") && cf.v4.contains(&"1.0.0.1") && cf.v6.contains(&"2606:4700:4700::1111"));
        let q = provider_info("quad9").unwrap();
        assert!(q.v4.contains(&"9.9.9.9") && q.v4.contains(&"149.112.112.112") && q.v6.contains(&"2620:fe::fe"));
        assert!(provider_info("google").unwrap().v4.contains(&"8.8.4.4"));
        assert!(provider_info("quad9-unfiltered").unwrap().v4.contains(&"9.9.9.10"));
        assert!(provider_info("cloudflare-malware").unwrap().v4.contains(&"1.1.1.2"));
        assert!(provider_info("cloudflare-family").unwrap().v4.contains(&"1.1.1.3"));
    }

    #[test]
    fn descriptions_and_tags_are_translated() {
        // Every English tr() key used by the table must have a German entry in desktop.rs.
        let source = include_str!("desktop.rs");
        let has = |key: &str| source.contains(&format!("\"{key}\" =>"));
        for p in PROVIDERS {
            assert!(has(p.desc), "missing German text for description of {}", p.id);
        }
        for t in ALL_TAGS {
            assert!(has(tag_label(t)), "missing German text for tag {:?}", t);
        }
        for p in PROVIDERS {
            for t in p.tags {
                assert!(ALL_TAGS.contains(t));
            }
        }
        // wording: no absolute anonymity claims
        for p in PROVIDERS {
            let d = p.desc.to_lowercase();
            assert!(!d.contains("anonymous") && !d.contains("untraceable") && !d.contains("completely"), "{}", p.id);
        }
        // "no logging" is always labelled as a statement of the provider
        assert!(tag_label(Tag::NoLogging).contains("provider states"));
    }

    #[test]
    fn only_valid_ip_literals_accepted() {
        assert_eq!(parse_servers("1.1.1.1, 9.9.9.9;2620:fe::fe  1.1.1.1").unwrap(), vec!["1.1.1.1", "9.9.9.9", "2620:fe::fe"]);
        assert_eq!(parse_servers("").unwrap(), Vec::<String>::new());
        assert_eq!(parse_servers("1.1.1.1#One.One.One.One").unwrap(), vec!["1.1.1.1#one.one.one.one"]);
        for bad in ["dns.google", "1.1.1", "256.1.1.1", "1.1.1.1/24", "1.1.1.1:53", "0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.1", "ff02::1", "255.255.255.255", "https://1.1.1.1", "fe80::1%eth0", "1.1.1.1#", "1.1.1.1#nodot", "1.1.1.1#-a.b", "1.1.1.1#a_b.c", "#dns.google", "1.1.1.1#a..b"] {
            assert_eq!(parse_servers(bad), Err(DnsError::InvalidAddress(bad.to_string())), "{bad}");
        }
        assert!(parse_servers("1.1.1.1 evil").is_err());
    }

    #[test]
    fn nm_version_guard() {
        for v in ["1.42.0", "1.42.2", "1.44.0", "1.46.4", "2.0.0", "1.50"] {
            assert!(nm_supports_server_names(v), "{v}");
        }
        for v in ["1.40.16", "1.36.0", "1.4", "", "garbage", "0.9.10"] {
            assert!(!nm_supports_server_names(v), "{v}");
        }
    }

    #[test]
    fn preset_maps_to_property_set() {
        let p = props_after(&enc("cloudflare", Mode::Opportunistic, &[]), true);
        assert_eq!(p[KEY_V4_DNS_DATA], Val::Strs(vec!["1.1.1.1#one.one.one.one".into(), "1.0.0.1#one.one.one.one".into()]));
        assert_eq!(p[KEY_V6_DNS_DATA], Val::Strs(vec!["2606:4700:4700::1111#one.one.one.one".into(), "2606:4700:4700::1001#one.one.one.one".into()]));
        assert!(!p.contains_key(KEY_V4_DNS) && !p.contains_key(KEY_V6_DNS));
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(true));
        assert_eq!(p[KEY_V6_IGNORE_AUTO], Val::Bool(true));
        assert_eq!(p[KEY_DOT], Val::Int(1));
        // old NetworkManager: plain addresses in ipv4.dns / ipv6.dns, opportunistic only
        let old = props_after(&enc("quad9", Mode::Opportunistic, &[]), false);
        assert_eq!(old[KEY_V4_DNS], Val::Strs(vec!["9.9.9.9".into(), "149.112.112.112".into()]));
        assert!(!old.contains_key(KEY_V4_DNS_DATA));
        assert_eq!(build_changes(&enc("quad9", Mode::Strict, &[]), false), Err(DnsError::StrictNeedsServerNames));
        let s = props_after(&enc("quad9", Mode::Strict, &[]), true);
        assert_eq!(s[KEY_DOT], Val::Int(2));
    }

    #[test]
    fn strict_never_leaves_empty_server_list() {
        for info in fixed_providers() {
            let p = props_after(&enc(info.id, Mode::Strict, &[]), true);
            let n = strs(&p, KEY_V4_DNS_DATA).len() + strs(&p, KEY_V6_DNS_DATA).len();
            assert_eq!(n, info.addresses().count());
            assert!(n >= 2);
            assert_eq!(p[KEY_DOT], Val::Int(2));
            assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(true));
        }
        for names in [true, false] {
            assert_eq!(build_changes(&enc(CUSTOM_ID, Mode::Opportunistic, &[]), names), Err(DnsError::NoServers));
            assert_eq!(build_changes(&enc(NEXTDNS_ID, Mode::Opportunistic, &[]), names), Err(DnsError::NoServers));
        }
        assert_eq!(build_changes(&enc(CUSTOM_ID, Mode::Strict, &[]), true), Err(DnsError::NoServers));
        assert!(matches!(build_changes(&enc(CUSTOM_ID, Mode::Strict, &["nope"]), true), Err(DnsError::InvalidAddress(_))));
        // custom v6-only strict: still non-empty and ignores router servers
        let p = props_after(&enc(CUSTOM_ID, Mode::Strict, &["2620:fe::fe#dns.quad9.net"]), true);
        assert_eq!(p[KEY_V6_DNS_DATA], Val::Strs(vec!["2620:fe::fe#dns.quad9.net".into()]));
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(true));
    }

    #[test]
    fn opportunistic_custom_v6_only_keeps_router_v4() {
        let p = props_after(&enc(CUSTOM_ID, Mode::Opportunistic, &["2620:fe::fe"]), true);
        assert_eq!(p[KEY_V4_IGNORE_AUTO], Val::Bool(false));
        assert_eq!(p[KEY_V6_IGNORE_AUTO], Val::Bool(true));
        // names are stripped for old NM
        let p = props_after(&enc(CUSTOM_ID, Mode::Opportunistic, &["10.0.0.53#dns.example.org"]), false);
        assert_eq!(p[KEY_V4_DNS], Val::Strs(vec!["10.0.0.53".into()]));
    }

    #[test]
    fn reset_restores_defaults() {
        let mut p = props_after(&enc("google", Mode::Strict, &[]), true);
        apply_changes(&mut p, &reset_changes());
        assert!(p.is_empty());
        assert_eq!(detect_state(&p), State::Automatic);
        let mut p2 = props_after(&enc("cloudflare", Mode::Opportunistic, &[]), false);
        apply_changes(&mut p2, &build_changes(&Choice::Automatic, true).unwrap());
        assert!(p2.is_empty());
        assert_eq!(reset_changes().len(), DNS_KEYS.len());
        assert!(reset_changes().iter().all(|c| c.value.is_none()));
        // every set choice writes every DNS key (no stale values)
        let keys: BTreeSet<&str> = build_changes(&enc("quad9", Mode::Strict, &[]), true).unwrap().iter().map(|c| c.key).collect();
        assert_eq!(keys, DNS_KEYS.iter().copied().collect());
    }

    #[test]
    fn detection_round_trips() {
        for info in fixed_providers() {
            for mode in [Mode::Opportunistic, Mode::Strict] {
                for names in [true, false] {
                    if mode == Mode::Strict && !names {
                        continue;
                    }
                    match detect_state(&props_after(&enc(info.id, mode, &[]), names)) {
                        State::Encrypted { provider, mode: m, servers } => {
                            assert_eq!((provider.as_str(), m), (info.id, mode));
                            assert_eq!(servers.len(), info.addresses().count());
                        }
                        other => panic!("unexpected {other:?}"),
                    }
                }
            }
        }
        match detect_state(&props_after(&enc(CUSTOM_ID, Mode::Strict, &["10.0.0.53", "2001:db8::53"]), true)) {
            State::Encrypted { provider, mode: Mode::Strict, servers } => {
                assert_eq!(provider, CUSTOM_ID);
                assert_eq!(servers.len(), 2);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn detection_of_foreign_configs() {
        let mut p = Props::new();
        p.insert(KEY_V4_DNS.into(), Val::Strs(vec!["10.0.0.1".into()]));
        p.insert(KEY_V4_IGNORE_AUTO.into(), Val::Bool(true));
        assert_eq!(detect_state(&p), State::PlainCustom { servers: vec!["10.0.0.1".into()] });
        p.insert(KEY_DOT.into(), Val::Int(0));
        assert!(matches!(detect_state(&p), State::PlainCustom { .. }));
        p.insert(KEY_DOT.into(), Val::Int(-1));
        assert!(matches!(detect_state(&p), State::PlainCustom { .. }));
        let mut q = Props::new();
        q.insert(KEY_DOT.into(), Val::Int(2));
        assert_eq!(detect_state(&q), State::Automatic);
        // provider match is order-insensitive and ignores the #name suffix
        let mut r = Props::new();
        r.insert(KEY_V4_DNS_DATA.into(), Val::Strs(vec!["8.8.4.4#dns.google".into(), "8.8.8.8#dns.google".into()]));
        r.insert(KEY_V6_DNS.into(), Val::Strs(vec!["2001:4860:4860::8844".into(), "2001:4860:4860::8888".into()]));
        r.insert(KEY_DOT.into(), Val::Int(1));
        assert!(matches!(detect_state(&r), State::Encrypted { ref provider, mode: Mode::Opportunistic, .. } if provider == "google"));
    }

    #[test]
    fn resolved_detection() {
        assert!(mode_supports_dot("systemd-resolved"));
        for m in ["dnsmasq", "default", "none", "", "unbound"] {
            assert!(!mode_supports_dot(m));
        }
    }

    // ---- privacy

    #[test]
    fn privacy_mapping() {
        let all = PrivacyOptions {
            wifi_mac: MacChoice::Random,
            eth_mac: MacChoice::Stable,
            ipv6_privacy: Tri::Enable,
            hide_hostname: Tri::Enable,
            local_discovery_off: Tri::Enable,
        };
        let mut wifi = Props::new();
        apply_changes(&mut wifi, &build_privacy_changes(&all, ConnKind::Wifi));
        assert_eq!(wifi[KEY_WIFI_MAC], Val::Str("random".into()));
        assert!(!wifi.contains_key(KEY_ETH_MAC));
        assert_eq!(wifi[KEY_IP6_PRIVACY], Val::Int(2));
        assert_eq!(wifi[KEY_V4_HOSTNAME], Val::Bool(false));
        assert_eq!(wifi[KEY_V6_HOSTNAME], Val::Bool(false));
        assert_eq!(wifi[KEY_LLMNR], Val::Int(0));
        assert_eq!(wifi[KEY_MDNS], Val::Int(0));
        let mut wired = Props::new();
        apply_changes(&mut wired, &build_privacy_changes(&all, ConnKind::Wired));
        assert_eq!(wired[KEY_ETH_MAC], Val::Str("stable".into()));
        assert!(!wired.contains_key(KEY_WIFI_MAC));
        // detection round trip
        let st = detect_privacy(&wifi, ConnKind::Wifi);
        assert_eq!(st, PrivacyState { mac: MacChoice::Random, ipv6_privacy: true, hide_hostname: true, local_discovery_off: true });
        // disabling removes again
        let off = PrivacyOptions { wifi_mac: MacChoice::Default, eth_mac: MacChoice::Default, ipv6_privacy: Tri::Disable, hide_hostname: Tri::Disable, local_discovery_off: Tri::Disable };
        apply_changes(&mut wifi, &build_privacy_changes(&off, ConnKind::Wifi));
        assert!(wifi.is_empty());
    }

    #[test]
    fn privacy_default_is_unchanged() {
        assert!(build_privacy_changes(&PrivacyOptions::KEEP, ConnKind::Wifi).is_empty());
        assert!(build_privacy_changes(&PrivacyOptions::KEEP, ConnKind::Wired).is_empty());
        let st = detect_privacy(&Props::new(), ConnKind::Wifi);
        assert_eq!(st, PrivacyState { mac: MacChoice::Default, ipv6_privacy: false, hide_hostname: false, local_discovery_off: false });
        // hostname is only "hidden" when both families say so
        let mut p = Props::new();
        p.insert(KEY_V4_HOSTNAME.into(), Val::Bool(false));
        assert!(!detect_privacy(&p, ConnKind::Wired).hide_hostname);
    }

    #[test]
    fn public_preset_contents() {
        let (priv_opts, dns) = public_network_preset();
        assert_eq!(priv_opts.wifi_mac, MacChoice::Random);
        assert_eq!(priv_opts.eth_mac, MacChoice::Random);
        assert_eq!(priv_opts.ipv6_privacy, Tri::Enable);
        assert_eq!(priv_opts.hide_hostname, Tri::Enable);
        assert_eq!(priv_opts.local_discovery_off, Tri::Enable);
        // opportunistic, never strict: strict can block captive portals
        match &dns {
            Choice::Encrypted { mode, provider, .. } => {
                assert_eq!(*mode, Mode::Opportunistic);
                assert!(provider_info(provider).is_some());
            }
            _ => panic!("preset must use encrypted DNS"),
        }
        assert!(build_changes(&dns, true).is_ok() && build_changes(&dns, false).is_ok());
    }

    // ---- resolvectl

    const SAMPLE_ENCRYPTED: &str = "\
Global
       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
resolv.conf mode: stub

Link 2 (wlan0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 9.9.9.9#dns.quad9.net
       DNS Servers: 9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net
                    2620:fe::fe#dns.quad9.net 2620:fe::9#dns.quad9.net
        DNS Domain: ~.
";

    const SAMPLE_PLAIN: &str = "\
Global
       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
resolv.conf mode: stub

Link 3 (enp3s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1 fd00::1
";

    #[test]
    fn parses_resolvectl_output() {
        let links = parse_resolvectl_status(SAMPLE_ENCRYPTED);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].name, "Global");
        assert_eq!(links[0].dot, DotState::Off);
        assert!(links[0].servers.is_empty());
        assert_eq!(links[1].name, "wlan0");
        assert_eq!(links[1].dot, DotState::Strict);
        assert_eq!(links[1].servers, vec!["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"]);
        let plain = parse_resolvectl_status(SAMPLE_PLAIN);
        assert_eq!(plain[1].servers, vec!["192.168.1.1", "fd00::1"]);
        assert_eq!(plain[1].dot, DotState::Off);
        assert!(parse_resolvectl_status("").is_empty());
        // newer systemd prints the opportunistic mode as a setting
        let opp = parse_resolvectl_status("Link 2 (eth0)\n         Protocols: +DefaultRoute DNSOverTLS=opportunistic\n       DNS Servers: 1.1.1.1\n");
        assert_eq!(opp[0].dot, DotState::Opportunistic);
    }

    #[test]
    fn evaluates_test_result() {
        let expected: Vec<String> = provider_info("quad9").unwrap().addresses().map(String::from).collect();
        let good = evaluate_status(&parse_resolvectl_status(SAMPLE_ENCRYPTED), &expected);
        assert_eq!(good.level, Level::Good);
        assert!(good.summary.contains("strict"));
        assert!(good.detail.contains("wlan0: 9.9.9.9"));
        let plain = evaluate_status(&parse_resolvectl_status(SAMPLE_PLAIN), &expected);
        assert_eq!(plain.level, Level::Warn);
        assert_eq!(plain.summary, "DNS lookups are not encrypted");
        let other: Vec<String> = vec!["8.8.8.8".into()];
        let mismatch = evaluate_status(&parse_resolvectl_status(SAMPLE_ENCRYPTED), &other);
        assert_eq!(mismatch.level, Level::Warn);
        let none = evaluate_status(&parse_resolvectl_status("Global\n       Protocols: -LLMNR\n"), &[]);
        assert_eq!(none.level, Level::Bad);
        // link without own TLS info inherits the global setting
        let inherit = evaluate_status(&parse_resolvectl_status("Global\n  Protocols: +DNSOverTLS\nLink 2 (eth0)\n  DNS Servers: 9.9.9.9\n"), &[]);
        assert_eq!(inherit.level, Level::Good);
        // all summary strings need German text
        let source = include_str!("desktop.rs");
        for s in [good.summary, plain.summary, mismatch.summary, none.summary] {
            assert!(source.contains(&format!("\"{s}\" =>")), "missing German for {s}");
        }
    }
}
