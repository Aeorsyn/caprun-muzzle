# caprun Muzzle — Smart-TV & Home Device Shield

A single-binary home network watchdog and pure-Rust DNS sinkhole that stops Smart TVs, streaming sticks, and Wi-Fi gadgets from phoning home at 3 AM—without breaking Netflix, YouTube, Disney+, or Prime Video.

## What It Does
* **Automatic Wi-Fi Device Mapping:** Reads `/proc/net/arp` and identifies device brands (Hisense, Samsung, LG, Roku, Sony, Amazon, Apple, Google, Wyze, Ring, etc.) with clickable friendly names.
* **3-State Per-Device Control (`OPEN` / `MUZZLE` / `QUARANTINE`):**
  * **`MUZZLE`:** Sinkholes ACR screen-watching, home-screen ad servers, and telemetry (`0.0.0.0`) while keeping a built-in **Streaming Safe-List** open so video playback never breaks.
  * **`QUARANTINE`:** Cuts off a misbehaving or compromised IoT gadget completely.
* **3 AM Snooping & Beaconing Alerts:** Flags quiet-hours phone-homes (`12 AM – 5 AM` local time) and periodic beaconing, translating cryptic tracking domains into plain English.

## Quickstart

```bash
cargo build --release
./target/release/caprun-muzzle
```

* **Web UI:** `http://<YOUR_LAN_IP>:8097` or `https://<YOUR_LAN_IP>:8445`
* **DNS Sinkhole (Test Mode):** `udp://0.0.0.0:5354` (forwards clean queries to `1.1.1.1:53` with `9.9.9.9:53` fallback)
* **Pointing Real Smart TVs at Muzzle:** Grant `cap_net_bind_service` and launch with `--dns-port 53` (or point your router/TV DNS at `<YOUR_LAN_IP>`):

```bash
sudo setcap cap_net_bind_service=eip ./target/release/caprun-muzzle
./target/release/caprun-muzzle --dns-port 53
```

* **Local Data:** `~/.local/share/caprun-muzzle/` (device profiles, custom blocklist, SQLite WAL DNS history).
