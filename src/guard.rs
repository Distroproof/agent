//! Runtime guard: what a running test may not do, and how we notice.
//!
//! - Disk: a test may write at most `limits.disk` to its system's own
//!   filesystem (overlay2 on ext4 has no per-container quota), checked every
//!   `timeouts.guard` seconds; over it the system is stopped.
//! - Crypto-mining pools: the egress firewall (deploy/distroproof-firewall)
//!   silently drops TCP to the usual pool ports, so a connection attempt
//!   hangs in SYN_SENT and shows up in /proc/net/tcp of the test system.
//!   Seen there: the system is stopped and the attempt reported as abuse.
//! - CPU after the test: when the steps are done, nothing should still burn
//!   CPU. Two high readings (threshold from the plan) are reported to the
//!   panel with the process list.

use std::net::Ipv4Addr;

/// TCP ports of public mining pools (stratum). Must match MINING_PORTS in
/// deploy/distroproof-firewall (a test checks).
pub const MINING_PORTS: &[u16] = &[
    3333, 3334, 3335, 3336, 3357, 4444, 5555, 5588, 6666, 7777, 10128, 10343, 14433, 14444, 15555,
    17777, 18081, 20535, 20580, 45560, 45700,
];

/// Connections in /proc/net/tcp(6) text to a mining-pool port, as
/// "203.0.113.9:3333 (connecting)". Listening sockets and other ports are
/// ignored.
pub fn mining_connections(proc_net: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in proc_net.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl local rem st ...
        if fields.len() < 4 || !fields[0].ends_with(':') {
            continue;
        }
        let (rem, state) = (fields[2], fields[3]);
        let Some((addr, port)) = rem.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let state = match state {
            "01" => "connected",
            "02" => "connecting",
            "03" => "connecting",
            _ => continue,
        };
        if !MINING_PORTS.contains(&port) {
            continue;
        }
        let ip = match addr.len() {
            8 => u32::from_str_radix(addr, 16)
                .map(|v| Ipv4Addr::from(u32::from_be(v)).to_string())
                .unwrap_or_else(|_| addr.to_string()),
            _ => format!("[{addr}]"),
        };
        let item = format!("{ip}:{port} ({state})");
        if !found.contains(&item) {
            found.push(item);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0200A8C0:A1B2 0971CBCB:0D05 02 00000001:00000000 01:00000064 00000002     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0200A8C0:A1B3 0971CBCB:01BB 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 20 4 30 10 -1
   3: 0200A8C0:A1B4 0971CBCB:115C 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 20 4 30 10 -1
";

    #[test]
    fn finds_connections_to_pool_ports() {
        assert_eq!(
            mining_connections(TCP),
            vec![
                "203.203.113.9:3333 (connecting)".to_string(),
                "203.203.113.9:4444 (connected)".to_string()
            ]
        );
        assert!(mining_connections("").is_empty());
        assert!(mining_connections("garbage\n1: x y").is_empty());
    }

    #[test]
    fn firewall_blocks_the_same_ports() {
        let fw = include_str!("../deploy/distroproof-firewall");
        let line = fw
            .lines()
            .find(|l| l.starts_with("MINING_PORTS="))
            .expect("MINING_PORTS in the firewall script");
        let listed: Vec<u16> = line
            .trim_start_matches("MINING_PORTS=")
            .trim_matches('"')
            .split([',', ' '])
            .filter(|p| !p.is_empty())
            .map(|p| p.parse().expect("port"))
            .collect();
        assert_eq!(listed, MINING_PORTS);
    }
}
