use chrono::Timelike;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

// Streaming & essential video CDNs that are NEVER sinkholed in MUZZLE mode
const STREAMING_SAFE_SUFFIXES: &[&str] = &[
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net",
    "youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "youtu.be",
    "disneyplus.com", "bamgrid.com", "dssott.com", "disney-plus.net",
    "hulu.com", "huluim.com", "hulustream.com",
    "primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "media-amazon.com",
    "discoveryplus.com", "disco-api.com", "max.com", "hbomax.com", "wbd.com",
    "plex.tv", "plex.direct", "spotify.com", "scdn.co", "twitch.tv", "ttvnw.net",
    "peacocktv.com", "paramountplus.com", "apple.com", "mzstatic.com",
];

// Built-in Smart-TV ACR, ad-injection, and IoT snooping signatures: (substring/suffix, plain-English meaning, category)
const TELEMETRY_RULES: &[(&str, &str, &str)] = &[
    // Hisense / VIDAA / Google TV
    ("hisense.com", "Hisense Smart-TV telemetry & viewing analytics", "TV-TRACKER"),
    ("vidaa.com", "VIDAA Smart-TV home-screen tracking & ad sync", "TV-TRACKER"),
    ("hismarttv.com", "Hisense TV cloud telemetry & ad config", "TV-TRACKER"),
    // Samsung Smart TV / ACR
    ("acr.samsungcloudsolution.com", "Samsung ACR screen-watching tracker (logs what you watch)", "TV-ACR"),
    ("samsungcloudsolution.com", "Samsung Smart-TV telemetry & ad beacon", "TV-TRACKER"),
    ("samsungqbe.com", "Samsung TV ad-targeting & viewing metrics", "TV-TRACKER"),
    ("samsungelectronics.com", "Samsung device telemetry ping", "TV-TRACKER"),
    ("lcprd1.samsungcloudsolution.net", "Samsung TV background usage logging", "TV-TRACKER"),
    // Roku
    ("logs.roku.com", "Roku viewing history & remote-press telemetry", "TV-TRACKER"),
    ("scribe.logs.roku.com", "Roku continuous background activity logger", "TV-TRACKER"),
    ("amoeba.ads.roku.com", "Roku home-screen ad & tracking server", "TV-ADS"),
    ("austin.logs.roku.com", "Roku ACR & channel analytics upload", "TV-ACR"),
    ("display.ravm.tv", "Roku / Smart-TV ad-impression tracker", "TV-ADS"),
    // LG webOS
    ("lgsmartad.com", "LG webOS ACR viewing tracker & ad injection", "TV-ACR"),
    ("ngfts.lge.com", "LG TV usage analytics & ad metadata", "TV-TRACKER"),
    ("ad.lgappstv.com", "LG Smart-TV ad network", "TV-ADS"),
    ("rdx2.lgtvsdp.com", "LG TV background telemetry upload", "TV-TRACKER"),
    // Vizio / Samba TV / Alphonso (ACR)
    ("samba.tv", "Samba TV ACR (fingerprints every show & commercial on screen)", "TV-ACR"),
    ("alphonso.tv", "Alphonso ACR audio/video viewing tracker", "TV-ACR"),
    ("inscape.tv", "Vizio Inscape ACR screen-capture telemetry", "TV-ACR"),
    // Amazon Fire TV / Echo
    ("device-metrics-us.amazon.com", "Amazon Fire TV / Echo usage & voice telemetry", "IOT-TRACKER"),
    ("device-metrics-us-2.amazon.com", "Amazon device background metrics upload", "IOT-TRACKER"),
    ("fls-na.amazon.com", "Amazon ad & interaction logger", "IOT-TRACKER"),
    // Google / Android TV Ads & Telemetry
    ("doubleclick.net", "Google cross-app advertising tracker", "ADS"),
    ("googleadservices.com", "Google ad click & impression tracker", "ADS"),
    ("app-measurement.com", "Android / Google TV app analytics tracker", "TELEMETRY"),
    ("firebaselogging-pa.googleapis.com", "Google TV background telemetry upload", "TELEMETRY"),
    // Smart-Home / Cheap Wi-Fi Cameras & IoT
    ("tuyaus.com", "Tuya smart-plug / camera cloud heartbeat", "IOT-CLOUD"),
    ("tuyacn.com", "Tuya overseas IoT cloud beacon", "IOT-CLOUD"),
    ("wyzecam.com", "Wyze camera telemetry & analytics", "IOT-TRACKER"),
    ("metrics.icloud.com", "Apple background diagnostic metrics", "TELEMETRY"),
    ("scorecardresearch.com", "Cross-device audience measurement tracker", "ADS"),
    ("demdex.net", "Adobe cross-device ad profiling tracker", "ADS"),
    ("omtrdc.net", "Adobe viewing & clickstream tracker", "ADS"),
    ("segment.io", "Third-party app behavior analytics", "TELEMETRY"),
    ("mixpanel.com", "Third-party user behavior analytics", "TELEMETRY"),
    ("branch.io", "Cross-app device fingerprinting tracker", "ADS"),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub name: String,
    pub mode: String, // "OPEN" | "MUZZLE" | "QUARANTINE"
    pub allowed_count: u64,
    pub blocked_count: u64,
    pub night_hits: u64,
    pub last_seen_ts: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct QueryEvent {
    pub id: i64,
    pub ts: u64,
    pub device_ip: String,
    pub device_name: String,
    pub domain: String,
    pub action: String, // "ALLOW" | "MUZZLED" | "QUARANTINED"
    pub category: String,
    pub plain_english: String,
    pub is_night: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SnooperAlert {
    pub device_ip: String,
    pub device_name: String,
    pub domain: String,
    pub plain_english: String,
    pub hits: usize,
    pub avg_interval_s: f64,
    pub jitter_cv_pct: f64,
    pub night_hits: usize,
    pub last_ts: u64,
}

#[derive(Clone)]
pub struct MuzzleEngine {
    devices_path: PathBuf,
    custom_block_path: PathBuf,
    devices: Arc<RwLock<HashMap<String, DeviceProfile>>>,
    custom_blocks: Arc<RwLock<HashSet<String>>>,
    beacon_map: Arc<RwLock<HashMap<(String, String), Vec<(u64, bool)>>>>,
    db: Arc<Mutex<Connection>>,
    dns_port: u16,
    upstream_dns: String,
}

impl MuzzleEngine {
    pub fn open_default(dns_port: u16, upstream_dns: String) -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
        let dir = PathBuf::from(home).join(".local/share/caprun-muzzle");
        let _ = fs::create_dir_all(&dir);
        let devices_path = dir.join("devices.json");
        let custom_block_path = dir.join("custom_blocks.txt");
        let db_path = dir.join("muzzle.db");

        let mut dev_map: HashMap<String, DeviceProfile> = HashMap::new();
        if let Ok(raw) = fs::read_to_string(&devices_path) {
            if let Ok(list) = serde_json::from_str::<Vec<DeviceProfile>>(&raw) {
                for d in list {
                    dev_map.insert(d.ip.clone(), d);
                }
            }
        }

        let mut custom = HashSet::new();
        if let Ok(raw) = fs::read_to_string(&custom_block_path) {
            for line in raw.lines() {
                let s = line.trim().to_ascii_lowercase();
                if !s.is_empty() && !s.starts_with('#') {
                    custom.insert(s);
                }
            }
        }

        let conn = Connection::open(&db_path)
            .unwrap_or_else(|_| Connection::open_in_memory().expect("in-memory sqlite"));
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=4000;
             CREATE TABLE IF NOT EXISTS dns_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts INTEGER NOT NULL,
                 device_ip TEXT NOT NULL,
                 device_name TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 action TEXT NOT NULL,
                 category TEXT NOT NULL,
                 plain_english TEXT NOT NULL,
                 is_night INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_events(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_dns_dev ON dns_events(device_ip);",
        );

        let eng = Self {
            devices_path,
            custom_block_path,
            devices: Arc::new(RwLock::new(dev_map)),
            custom_blocks: Arc::new(RwLock::new(custom)),
            beacon_map: Arc::new(RwLock::new(HashMap::new())),
            db: Arc::new(Mutex::new(conn)),
            dns_port,
            upstream_dns,
        };
        eng.scan_lan_arp();
        eng
    }

    fn save_devices(&self) {
        let list: Vec<DeviceProfile> = self.devices.read().unwrap().values().cloned().collect();
        if let Ok(raw) = serde_json::to_string_pretty(&list) {
            let _ = fs::write(&self.devices_path, raw);
        }
    }

    pub fn scan_lan_arp(&self) -> usize {
        let Ok(txt) = fs::read_to_string("/proc/net/arp") else {
            return self.devices.read().unwrap().len();
        };
        let now = now_s();
        let mut changed = false;
        {
            let mut map = self.devices.write().unwrap();
            for line in txt.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let ip = cols[0].trim();
                let flags = cols[2].trim();
                let mac = cols[3].trim().to_ascii_lowercase();
                if flags == "0x0" || mac == "00:00:00:00:00:00" || ip.starts_with("127.") {
                    continue;
                }
                let vendor = lookup_mac_vendor(&mac);
                if let Some(dev) = map.get_mut(ip) {
                    dev.mac = mac;
                    if dev.vendor == "Unknown Device" && vendor != "Unknown Device" {
                        dev.vendor = vendor.to_string();
                    }
                    dev.last_seen_ts = now;
                } else {
                    let is_tv = matches!(vendor, "Hisense TV" | "Samsung" | "LG Electronics" | "Roku" | "Sony" | "Vizio");
                    let default_name = if is_tv {
                        format!("{vendor} ({ip})")
                    } else {
                        format!("{vendor} • {ip}")
                    };
                    map.insert(
                        ip.to_string(),
                        DeviceProfile {
                            ip: ip.to_string(),
                            mac,
                            vendor: vendor.to_string(),
                            name: default_name,
                            // Smart TVs default straight to MUZZLE; other devices start OPEN
                            mode: if is_tv { "MUZZLE".into() } else { "OPEN".into() },
                            allowed_count: 0,
                            blocked_count: 0,
                            night_hits: 0,
                            last_seen_ts: now,
                        },
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.save_devices();
        }
        self.devices.read().unwrap().len()
    }

    pub fn set_device_mode(&self, ip: &str, mode: &str) -> Result<DeviceProfile, String> {
        let norm = match mode.trim().to_ascii_uppercase().as_str() {
            "OPEN" => "OPEN",
            "MUZZLE" => "MUZZLE",
            "QUARANTINE" => "QUARANTINE",
            other => return Err(format!("Invalid mode '{other}'. Use OPEN, MUZZLE, or QUARANTINE.")),
        };
        let mut map = self.devices.write().unwrap();
        let entry = map.entry(ip.to_string()).or_insert_with(|| DeviceProfile {
            ip: ip.to_string(),
            mac: "manual".into(),
            vendor: "Home Device".into(),
            name: format!("Device {ip}"),
            mode: norm.into(),
            allowed_count: 0,
            blocked_count: 0,
            night_hits: 0,
            last_seen_ts: now_s(),
        });
        entry.mode = norm.into();
        let out = entry.clone();
        drop(map);
        self.save_devices();
        Ok(out)
    }

    pub fn rename_device(&self, ip: &str, name: &str) -> Result<DeviceProfile, String> {
        let clean = name.trim();
        if clean.is_empty() {
            return Err("Device name cannot be empty.".into());
        }
        let mut map = self.devices.write().unwrap();
        let Some(dev) = map.get_mut(ip) else {
            return Err(format!("Device {ip} not found."));
        };
        dev.name = clean.chars().take(60).collect();
        let out = dev.clone();
        drop(map);
        self.save_devices();
        Ok(out)
    }

    pub fn add_custom_block(&self, domain: &str) -> Result<String, String> {
        let d = domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim_matches('.')
            .to_ascii_lowercase();
        if d.len() < 3 || !d.contains('.') {
            return Err("Enter a valid domain (e.g. ads.example.com).".into());
        }
        self.custom_blocks.write().unwrap().insert(d.clone());
        let all: Vec<String> = self.custom_blocks.read().unwrap().iter().cloned().collect();
        let _ = fs::write(&self.custom_block_path, all.join("\n"));
        Ok(d)
    }

    pub fn remove_custom_block(&self, domain: &str) -> bool {
        let d = domain.trim().to_ascii_lowercase();
        let removed = self.custom_blocks.write().unwrap().remove(&d);
        if removed {
            let all: Vec<String> = self.custom_blocks.read().unwrap().iter().cloned().collect();
            let _ = fs::write(&self.custom_block_path, all.join("\n"));
        }
        removed
    }

    /// Evaluates a DNS domain request for `device_ip`, records telemetry, and returns `(should_sinkhole, action, category, plain_english)`.
    pub fn evaluate_dns_query(
        &self,
        device_ip: &str,
        raw_domain: &str,
        force_night: Option<bool>,
    ) -> (bool, String, String, String) {
        let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let is_night = force_night.unwrap_or_else(is_quiet_hours_local);
        let now = now_s();

        // Ensure device exists in device table
        let (dev_name, mode) = {
            let mut map = self.devices.write().unwrap();
            let dev = map.entry(device_ip.to_string()).or_insert_with(|| DeviceProfile {
                ip: device_ip.to_string(),
                mac: "dns-discovered".into(),
                vendor: "Home Device".into(),
                name: format!("Device {device_ip}"),
                mode: "OPEN".into(),
                allowed_count: 0,
                blocked_count: 0,
                night_hits: 0,
                last_seen_ts: now,
            });
            dev.last_seen_ts = now;
            (dev.name.clone(), dev.mode.clone())
        };

        let is_streaming_safe = STREAMING_SAFE_SUFFIXES
            .iter()
            .any(|s| domain == *s || domain.ends_with(&format!(".{s}")));

        let (matched_tracker, plain_desc, category) = self.classify_domain(&domain, is_streaming_safe);

        let (sinkhole, action) = if mode == "QUARANTINE" {
            (true, "QUARANTINED".to_string())
        } else if mode == "MUZZLE" && !is_streaming_safe && matched_tracker {
            (true, "MUZZLED".to_string())
        } else {
            (false, "ALLOW".to_string())
        };

        // Update device counters
        {
            let mut map = self.devices.write().unwrap();
            if let Some(dev) = map.get_mut(device_ip) {
                if sinkhole {
                    dev.blocked_count += 1;
                } else {
                    dev.allowed_count += 1;
                }
                if is_night && matched_tracker {
                    dev.night_hits += 1;
                }
            }
        }

        // Track periodic beaconing & quiet-hours snooping
        if matched_tracker || is_night {
            let mut bm = self.beacon_map.write().unwrap();
            let hist = bm.entry((device_ip.to_string(), domain.clone())).or_default();
            hist.push((now, is_night));
            if hist.len() > 30 {
                hist.remove(0);
            }
        }

        // Persist to SQLite WAL
        if let Ok(conn) = self.db.lock() {
            let _ = conn.execute(
                "INSERT INTO dns_events (ts, device_ip, device_name, domain, action, category, plain_english, is_night)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    now as i64,
                    device_ip,
                    dev_name,
                    domain,
                    action,
                    category,
                    plain_desc,
                    if is_night { 1 } else { 0 }
                ],
            );
        }

        (sinkhole, action, category, plain_desc)
    }

    fn classify_domain(&self, domain: &str, is_streaming_safe: bool) -> (bool, String, String) {
        if is_streaming_safe {
            return (
                false,
                "Protected streaming video / media playback server".into(),
                "STREAMING-SAFE".into(),
            );
        }
        {
            let custom = self.custom_blocks.read().unwrap();
            if custom.iter().any(|c| domain == *c || domain.ends_with(&format!(".{c}"))) {
                return (
                    true,
                    "Blocked by your custom Muzzle rule".into(),
                    "CUSTOM-BLOCK".into(),
                );
            }
        }
        for (pat, desc, cat) in TELEMETRY_RULES {
            if domain == *pat || domain.ends_with(&format!(".{pat}")) || domain.contains(pat) {
                return (true, (*desc).to_string(), (*cat).to_string());
            }
        }
        // Heuristic catch for obvious telemetry subdomains
        for kw in ["telemetry.", "metrics.", "analytics.", "ads.", "adserver.", "tracking.", "pixel.", "acr."] {
            if domain.starts_with(kw) || domain.contains(&format!(".{kw}")) {
                return (
                    true,
                    "Background advertising or device telemetry endpoint".into(),
                    "TELEMETRY".into(),
                );
            }
        }
        (false, "Normal internet connection".into(), "NORMAL".into())
    }

    pub fn snooper_alerts(&self) -> Vec<SnooperAlert> {
        let devs = self.devices.read().unwrap();
        let bm = self.beacon_map.read().unwrap();
        let mut out = Vec::new();

        for ((ip, domain), samples) in bm.iter() {
            let night_hits = samples.iter().filter(|(_, n)| *n).count();
            let times: Vec<u64> = samples.iter().map(|(t, _)| *t).collect();
            let (avg, cv) = calc_beacon_stats(&times).unwrap_or((0.0, 100.0));
            let is_periodic = samples.len() >= 4 && cv <= 30.0;

            if night_hits > 0 || is_periodic {
                let dname = devs
                    .get(ip)
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| ip.clone());
                let (_, desc, _) = self.classify_domain(domain, false);
                out.push(SnooperAlert {
                    device_ip: ip.clone(),
                    device_name: dname,
                    domain: domain.clone(),
                    plain_english: desc,
                    hits: samples.len(),
                    avg_interval_s: (avg * 10.0).round() / 10.0,
                    jitter_cv_pct: (cv * 10.0).round() / 10.0,
                    night_hits,
                    last_ts: *times.last().unwrap_or(&0),
                });
            }
        }
        out.sort_by(|a, b| b.night_hits.cmp(&a.night_hits).then(b.hits.cmp(&a.hits)));
        out.truncate(30);
        out
    }

    pub fn recent_events(&self, limit: usize) -> Vec<QueryEvent> {
        let Ok(conn) = self.db.lock() else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, ts, device_ip, device_name, domain, action, category, plain_english, is_night
             FROM dns_events ORDER BY id DESC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![limit.clamp(1, 200) as i64], |r| {
            Ok(QueryEvent {
                id: r.get(0)?,
                ts: r.get::<_, i64>(1)? as u64,
                device_ip: r.get(2)?,
                device_name: r.get(3)?,
                domain: r.get(4)?,
                action: r.get(5)?,
                category: r.get(6)?,
                plain_english: r.get(7)?,
                is_night: r.get::<_, i64>(8)? != 0,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn snapshot(&self, lan_ip: &str) -> serde_json::Value {
        let mut devs: Vec<DeviceProfile> = self.devices.read().unwrap().values().cloned().collect();
        devs.sort_by(|a, b| b.blocked_count.cmp(&a.blocked_count).then(b.last_seen_ts.cmp(&a.last_seen_ts)));

        let total_blocked: u64 = devs.iter().map(|d| d.blocked_count).sum();
        let total_allowed: u64 = devs.iter().map(|d| d.allowed_count).sum();
        let muzzled_count = devs.iter().filter(|d| d.mode == "MUZZLE" || d.mode == "QUARANTINE").count();
        let custom_blocks: Vec<String> = self.custom_blocks.read().unwrap().iter().cloned().collect();

        serde_json::json!({
            "ok": true,
            "lan_ip": lan_ip,
            "dns_port": self.dns_port,
            "upstream_dns": self.upstream_dns,
            "device_count": devs.len(),
            "muzzled_count": muzzled_count,
            "total_blocked": total_blocked,
            "total_allowed": total_allowed,
            "rule_count": TELEMETRY_RULES.len() + custom_blocks.len(),
            "devices": devs,
            "snoopers": self.snooper_alerts(),
            "events": self.recent_events(80),
            "custom_blocks": custom_blocks,
        })
    }

    // ==================== EMBEDDED PURE-RUST DNS SINKHOLE SERVER ====================

    pub async fn run_dns_server(self) {
        let bind_addr = format!("0.0.0.0:{}", self.dns_port);
        let sock = match UdpSocket::bind(&bind_addr).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                eprintln!("[caprun-muzzle] DNS sinkhole could not bind {bind_addr}: {e}");
                return;
            }
        };
        eprintln!(
            "[caprun-muzzle] Smart-TV DNS Sinkhole listening on udp://{bind_addr} (upstream {})",
            self.upstream_dns
        );

        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                continue;
            };
            let pkt = buf[..len].to_vec();
            let eng = self.clone();
            let sock_c = sock.clone();
            tokio::spawn(async move {
                eng.handle_dns_packet(sock_c, peer, pkt).await;
            });
        }
    }

    async fn handle_dns_packet(&self, sock: Arc<UdpSocket>, peer: SocketAddr, pkt: Vec<u8>) {
        let Some((qname, qtype, q_end)) = parse_dns_question(&pkt) else {
            return;
        };
        let device_ip = peer.ip().to_string();
        let (should_sinkhole, _, _, _) = self.evaluate_dns_query(&device_ip, &qname, None);

        if should_sinkhole {
            let resp = build_sinkhole_reply(&pkt, qtype, q_end);
            let _ = sock.send_to(&resp, peer).await;
            return;
        }

        // Forward clean/streaming queries to upstream DNS (1.1.1.1:53 -> fallback 9.9.9.9:53)
        if let Some(reply) = forward_dns_udp(&pkt, &self.upstream_dns).await {
            let _ = sock.send_to(&reply, peer).await;
        } else if let Some(reply) = forward_dns_udp(&pkt, "9.9.9.9:53").await {
            let _ = sock.send_to(&reply, peer).await;
        }
    }
}

// ==================== RFC 1035 DNS WIRE PARSER & SINKHOLE BUILDER ====================

fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels: Vec<String> = Vec::new();
    while off < pkt.len() {
        let l = pkt[off] as usize;
        off += 1;
        if l == 0 {
            break;
        }
        if l > 63 || off + l > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[off..off + l]).to_string());
        off += l;
    }
    if off + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let q_end = off + 4;
    Some((labels.join("."), qtype, q_end))
}

fn build_sinkhole_reply(req: &[u8], qtype: u16, q_end: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(q_end + 32);
    // Transaction ID
    out.extend_from_slice(&req[0..2]);

    if qtype == 1 || qtype == 28 {
        // NOERROR with 1 answer pointing to 0.0.0.0 (A) or :: (AAAA)
        out.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        out.extend_from_slice(&[0x00, 0x01]); // ANCOUNT=1
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS=0, AR=0
        out.extend_from_slice(&req[12..q_end]);
        out.extend_from_slice(&[0xC0, 0x0C]); // Name pointer -> offset 12
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]); // Class IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        if qtype == 1 {
            out.extend_from_slice(&[0x00, 0x04, 0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&[0x00, 0x10]);
            out.extend_from_slice(&[0u8; 16]);
        }
    } else {
        // NXDOMAIN for HTTPS/SVCB/TXT/etc.
        out.extend_from_slice(&[0x81, 0x83]);
        out.extend_from_slice(&[0x00, 0x01]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        out.extend_from_slice(&req[12..q_end]);
    }
    out
}

async fn forward_dns_udp(pkt: &[u8], upstream: &str) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(pkt, upstream).await.ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..n].to_vec())
}

// ==================== MAC OUI VENDOR LOOKUP & HELPERS ====================

fn lookup_mac_vendor(mac: &str) -> &'static str {
    let p = mac.get(0..8).unwrap_or("");
    match p {
        "d8:31:34" | "b8:3e:59" | "dc:3a:5e" | "ac:3a:7a" | "c8:3a:6b" => "Roku",
        "00:1a:2b" | "2c:d0:5a" | "4c:3b:df" | "70:c7:f2" | "5c:41:5a" | "a4:30:7a" => "Hisense TV",
        "00:12:fb" | "14:49:e0" | "24:4b:03" | "50:85:69" | "78:bd:bc" | "84:25:db" | "cc:07:ab" => "Samsung",
        "00:1c:62" | "10:f9:6f" | "3c:bd:d8" | "58:a2:b5" | "78:5d:c8" | "a8:23:fe" => "LG Electronics",
        "00:13:a9" | "04:5d:4b" | "30:52:cb" | "78:84:3c" | "ac:9b:0a" | "fc:f1:52" => "Sony",
        "34:d2:70" | "44:65:0d" | "68:54:fd" | "74:c2:46" | "a0:02:dc" | "fc:65:de" => "Amazon",
        "28:cf:e9" | "3c:06:30" | "6c:40:08" | "a4:83:e7" | "d0:a6:37" | "f0:18:98" => "Apple",
        "3c:5a:b4" | "54:60:09" | "94:eb:2c" | "d8:6c:63" | "f4:f5:d8" => "Google",
        "2c:aa:8e" | "7c:78:b2" | "d0:3f:27" => "Wyze Camera",
        "24:5e:be" | "34:3e:a4" | "54:e0:19" => "Ring / Smart Home",
        "50:c7:bf" | "b0:be:76" | "e8:de:27" => "TP-Link Smart Home",
        "24:0a:c4" | "30:ae:a4" | "84:cc:a8" | "ec:fa:bc" => "Espressif IoT",
        "98:b6:e9" | "e8:4e:ce" | "7c:bb:8a" => "Nintendo",
        _ => "Unknown Device",
    }
}

fn is_quiet_hours_local() -> bool {
    let h = chrono::Local::now().hour();
    h < 5
}

fn calc_beacon_stats(times: &[u64]) -> Option<(f64, f64)> {
    if times.len() < 4 {
        return None;
    }
    let deltas: Vec<f64> = times
        .windows(2)
        .filter_map(|w| if w[1] > w[0] { Some((w[1] - w[0]) as f64) } else { None })
        .collect();
    if deltas.len() < 3 {
        return None;
    }
    let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let var = deltas.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / deltas.len() as f64;
    Some((mean, (var.sqrt() / mean) * 100.0))
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
