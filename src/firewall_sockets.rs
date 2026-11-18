//! Read-only socket inventory. A listening socket does not prove reachability:
//! local firewall rules, routing and upstream devices may still block traffic.
use std::net::IpAddr;
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListeningSocket {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// `None` also covers sockets whose owning process is hidden by the OS.
    pub process: Option<String>,
    pub loopback_only: bool,
}

/// Parse numeric, headerless `ss -H -tulpn` output. Ignore malformed lines.
pub fn parse_ss(output: &str) -> Vec<ListeningSocket> {
    output.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 6 || !matches!(fields[0], "tcp" | "udp") {
            return None;
        }
        if fields[0] == "tcp" && fields[1] != "LISTEN" { return None; }
        if fields[0] == "udp" && fields[1] != "UNCONN" { return None; }
        let (address, port) = fields[4].rsplit_once(':')?;
        let port: u16 = port.parse().ok()?;
        let address = address.trim_start_matches('[').trim_end_matches(']');
        if address.is_empty() { return None; }
        let ip = address.split('%').next().unwrap_or(address);
        let loopback_only = ip.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
        let process = line.split_once("users:((\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(name, _)| name.to_owned());
        Some(ListeningSocket {
            protocol: fields[0].to_owned(), address: address.to_owned(), port, process,
            loopback_only,
        })
    }).collect()
}

/// Obtain an unprivileged snapshot. A failure must be presented as an error,
/// not as an empty (apparently safe) socket list.
pub fn listening_sockets() -> std::io::Result<Vec<ListeningSocket>> {
    let output = Command::new("ss").args(["-H", "-tulpn"]).output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!("ss failed: {}", String::from_utf8_lossy(&output.stderr).trim())));
    }
    Ok(parse_ss(&String::from_utf8_lossy(&output.stdout)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_ipv4_ipv6_and_hidden_process() {
        let input = "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:((\"sshd\",pid=12,fd=3))\n\
                     tcp LISTEN 0 64 [::1]:443 [::]:*\n\
                     udp UNCONN 0 0 [fe80::1%eth0]:5353 [::]:*\n\
                     udp UNCONN 0 0 *:123 *:*\n";
        let sockets = parse_ss(input);
        assert_eq!(sockets.len(), 4);
        assert_eq!(sockets[0].process.as_deref(), Some("sshd"));
        assert!(sockets[0].loopback_only && sockets[1].loopback_only);
        assert_eq!(sockets[2].address, "fe80::1%eth0");
        assert!(!sockets[3].loopback_only);
        assert_eq!(sockets[1].process, None);
    }
    #[test]
    fn rejects_malformed_and_non_listening_rows() {
        let input = "tcp ESTAB 0 0 1.2.3.4:22 1.2.3.5:99\nudp UNCONN 0 0 *:99999 *:*\ntcp LISTEN 0\nraw UNCONN 0 0 *:4 *:*\n";
        assert!(parse_ss(input).is_empty());
    }
}
