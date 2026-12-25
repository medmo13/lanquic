use crate::crypto::compute_beacon_tag;
use crate::lan_guard::{detect_primary_lan_ipv4, is_lan_ip, lan_broadcast_ipv4};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

pub const DISCOVERY_PORT: u16 = 53319;
pub const MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 88);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beacon {
    pub proto: String,
    pub alias: String,
    pub device_id: String,
    pub quic_port: u16,
    pub ts_ms: u64,
    pub auth_tag: [u8; 16],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEntry {
    pub alias: String,
    pub device_id: String,
    pub addr: SocketAddr,
    pub last_seen_ms: u64,
}

#[derive(Clone, Default)]
pub struct PeerTable {
    inner: Arc<RwLock<HashMap<String, (PeerEntry, Instant)>>>,
}

impl PeerTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn upsert(&self, entry: PeerEntry) {
        let mut map = self.inner.write().await;
        map.insert(entry.device_id.clone(), (entry, Instant::now()));
    }

    pub async fn list_active(&self, max_age: Duration) -> Vec<PeerEntry> {
        let mut map = self.inner.write().await;
        let now = Instant::now();
        map.retain(|_, (_, seen)| now.duration_since(*seen) <= max_age);
        let mut list: Vec<PeerEntry> = map.values().map(|(e, _)| e.clone()).collect();
        list.sort_by(|a, b| a.alias.cmp(&b.alias).then_with(|| a.addr.cmp(&b.addr)));
        list
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn make_beacon(alias: &str, device_id: &str, quic_port: u16, token: &str) -> Beacon {
    let ts_ms = now_ms();
    let auth_tag = compute_beacon_tag(token, device_id, alias, quic_port, ts_ms);
    Beacon {
        proto: "lanquic/1".to_string(),
        alias: alias.to_string(),
        device_id: device_id.to_string(),
        quic_port,
        ts_ms,
        auth_tag,
    }
}

pub fn verify_beacon(beacon: &Beacon, token: &str) -> bool {
    if beacon.proto != "lanquic/1" {
        return false;
    }
    let expected = compute_beacon_tag(
        token,
        &beacon.device_id,
        &beacon.alias,
        beacon.quic_port,
        beacon.ts_ms,
    );
    expected
        .iter()
        .zip(beacon.auth_tag.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn bind_discovery_socket() -> std::io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, DISCOVERY_PORT))
        .or_else(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))?;
    std_sock.set_broadcast(true)?;
    std_sock.set_nonblocking(true)?;
    let _ = std_sock.join_multicast_v4(&MCAST_ADDR, &Ipv4Addr::UNSPECIFIED);
    let _ = std_sock.set_multicast_loop_v4(false);
    UdpSocket::from_std(std_sock)
}

/// Runs periodic offline LAN discovery (multicast + subnet broadcast).
pub async fn run_discovery_loop(
    alias: String,
    device_id: String,
    quic_port: u16,
    token: String,
    table: PeerTable,
) {
    let sock = match bind_discovery_socket() {
        Ok(s) => Arc::new(s),
        Err(_) => return,
    };

    let sock_tx = sock.clone();
    let alias_tx = alias.clone();
    let dev_tx = device_id.clone();
    let token_tx = token.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(1500));
        loop {
            interval.tick().await;
            let beacon = make_beacon(&alias_tx, &dev_tx, quic_port, &token_tx);
            if let Ok(bytes) = serde_json::to_vec(&beacon) {
                let _ = sock_tx
                    .send_to(&bytes, SocketAddrV4::new(MCAST_ADDR, DISCOVERY_PORT))
                    .await;
                if let Some(local_ip) = detect_primary_lan_ipv4() {
                    let bcast = lan_broadcast_ipv4(local_ip);
                    let _ = sock_tx
                        .send_to(&bytes, SocketAddrV4::new(bcast, DISCOVERY_PORT))
                        .await;
                }
                let _ = sock_tx
                    .send_to(&bytes, SocketAddrV4::new(Ipv4Addr::BROADCAST, DISCOVERY_PORT))
                    .await;
            }
        }
    });

    let mut buf = [0u8; 2048];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((len, src)) => {
                if !is_lan_ip(src.ip()) {
                    continue;
                }
                if let Ok(beacon) = serde_json::from_slice::<Beacon>(&buf[..len]) {
                    if beacon.device_id == device_id
                        || beacon.device_id == "scan-probe"
                        || beacon.quic_port == 0
                    {
                        continue;
                    }
                    if !verify_beacon(&beacon, &token) {
                        continue;
                    }
                    let ip: IpAddr = src.ip();
                    table
                        .upsert(PeerEntry {
                            alias: beacon.alias,
                            device_id: beacon.device_id,
                            addr: SocketAddr::new(ip, beacon.quic_port),
                            last_seen_ms: now_ms(),
                        })
                        .await;
                }
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One-shot LAN scan (used by `lanquic peers` when no daemon socket is running).
pub async fn scan_once(token: &str, timeout: Duration) -> Vec<PeerEntry> {
    let table = PeerTable::new();
    let sock = match bind_discovery_socket() {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    let probe = make_beacon("lanquic-scan", "scan-probe", 0, token);
    if let Ok(bytes) = serde_json::to_vec(&probe) {
        let _ = sock
            .send_to(&bytes, SocketAddrV4::new(MCAST_ADDR, DISCOVERY_PORT))
            .await;
        if let Some(local_ip) = detect_primary_lan_ipv4() {
            let bcast = lan_broadcast_ipv4(local_ip);
            let _ = sock
                .send_to(&bytes, SocketAddrV4::new(bcast, DISCOVERY_PORT))
                .await;
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => {
                if !is_lan_ip(src.ip()) {
                    continue;
                }
                if let Ok(beacon) = serde_json::from_slice::<Beacon>(&buf[..len]) {
                    if beacon.quic_port == 0
                        || beacon.device_id == "scan-probe"
                        || !verify_beacon(&beacon, token)
                    {
                        continue;
                    }
                    table
                        .upsert(PeerEntry {
                            alias: beacon.alias,
                            device_id: beacon.device_id,
                            addr: SocketAddr::new(src.ip(), beacon.quic_port),
                            last_seen_ms: now_ms(),
                        })
                        .await;
                }
            }
            _ => break,
        }
    }
    table.list_active(Duration::from_secs(30)).await
}

/// LocalSend-style active Wi-Fi discovery: runs UDP multicast/broadcast in parallel with
/// a bounded concurrent `/24` QUIC ping sweep so peers are found even when routers drop multicast.
pub async fn active_lan_scan(
    node: Arc<crate::daemon::LanNode>,
    quic_port: u16,
) -> Vec<(PeerEntry, Option<f64>)> {
    use tokio::sync::Semaphore;

    let token = node.cfg.token.clone();
    let self_ip = detect_primary_lan_ipv4();
    let self_dev = node.cfg.identity.device_id.clone();

    let udp_task = tokio::spawn(async move { scan_once(&token, Duration::from_millis(900)).await });

    let mut found: HashMap<SocketAddr, (PeerEntry, Option<f64>)> = HashMap::new();

    if let Some(local_v4) = self_ip {
        let oct = local_v4.octets();
        let sem = Arc::new(Semaphore::new(48));
        let mut handles = Vec::with_capacity(253);
        for host in 1u8..=254u8 {
            if host == oct[3] {
                continue;
            }
            let ip = Ipv4Addr::new(oct[0], oct[1], oct[2], host);
            let addr = SocketAddr::new(IpAddr::V4(ip), quic_port);
            let sem_c = sem.clone();
            let node_c = node.clone();
            let self_dev_c = self_dev.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return None;
                };
                match tokio::time::timeout(Duration::from_millis(350), node_c.ping(addr, 0)).await {
                    Ok(Ok((rtt, resp))) if resp.server_device_id != self_dev_c => Some((
                        PeerEntry {
                            alias: resp.server_alias,
                            device_id: resp.server_device_id,
                            addr,
                            last_seen_ms: now_ms(),
                        },
                        Some(rtt.as_secs_f64() * 1000.0),
                    )),
                    _ => None,
                }
            }));
        }
        for h in handles {
            if let Ok(Some((entry, rtt_ms))) = h.await {
                found.insert(entry.addr, (entry, rtt_ms));
            }
        }
    }

    if let Ok(udp_peers) = udp_task.await {
        for p in udp_peers {
            if p.device_id == self_dev {
                continue;
            }
            found.entry(p.addr).or_insert((p, None));
        }
    }

    let mut out: Vec<(PeerEntry, Option<f64>)> = found.into_values().collect();
    out.sort_by(|a, b| a.0.alias.cmp(&b.0.alias).then_with(|| a.0.addr.cmp(&b.0.addr)));
    out
}
