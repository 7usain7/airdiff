# Wi-Fi Live Diagnostics, LAN & Rogue-AP Monitor

A cross-platform, local-first terminal dashboard (TUI) built with Python and [Textual](https://textual.textualize.io/) for real-time Wi-Fi diagnostics, channel congestion analysis, passive LAN discovery, baseline anomaly/rogue-AP detection, and AI-assisted RF security audits.

## Features

- **Live Telemetry & Sparklines:** Real-time connected signal tracking alongside continuous ping latency, jitter, and packet loss (2-second ping interval, 15-second Wi-Fi/LAN scan interval).
- **Nearby Networks Table:** Lists nearby access points sorted by connection state and signal strength, showing SSID, BSSID, OUI vendor, band (2.4 / 5 / 6 GHz), channel, signal, security mode, and PHY mode.
- **Passive LAN Discovery:** Reads the local OS ARP/neighbor cache to list active LAN hosts, resolves hostnames, identifies OUI vendors, strips broadcast/multicast noise, and distinguishes **Hardware OUI** vs. **Randomized** (locally administered) MAC addresses.
- **Baseline Profiles, Incremental Trust & Rogue-AP / MITM Diff:** Lock a SHA-256-verified snapshot per network profile (`--profile home`, `--profile auto`, or default `output/baseline.json`) with overwrite protection and single-row incremental trust (`t`) to automatically flag:
  - Security downgrades (e.g., WPA3/WPA2 switching to Open/WEP)
  - Known SSIDs broadcasting from an unexpected BSSID or mismatched OUI vendor (Evil Twin indicator)
  - SSID lookalikes, trailing-space spoofs, and Unicode/zero-width homoglyphs
  - Connected-AP drift and sudden RSSI spikes
  - Default gateway IP/MAC changes and single-scan ARP spoofing conflicts (duplicate IP/MAC claims)
  - DNS server changes and DNS hijack / captive-portal redirection to private IPs
  - Passive deauth / jamming heuristics (correlating packet-loss bursts or disconnects with RF alerts)
  - Unknown MAC addresses or IP changes on your local LAN
- **Live Filtering & Headless Watch Mode:** Press `/` to filter APs and LAN hosts in real time, or run headless via `--once` (JSON/exit-code automation) and `--watch` (continuous background monitor).
- **Persistent Alerts Log & Notifications:** Deduplicates and appends alerts/warnings to `output/alerts.jsonl` (with automatic log rotation), shown in the **Alerts Log** tab with toggleable terminal bell / OS notifications (`n`).
- **Channel Congestion View:** Per-band channel occupancy bars (2.4 GHz, 5 GHz, 6 GHz) with quick flags for Open, WEP, or TKIP networks.
- **Hardened AI-Powered RF & Security Audit:** Sanitizes untrusted telemetry strings (SSIDs, hostnames) against prompt injection, warns on unencrypted remote `http://` endpoints, and renders a structured Markdown audit from any OpenAI-compatible LLM endpoint (defaults to local [Ollama](https://ollama.com/)).

## Requirements

- **Python 3.9+**
- **Dependencies:** `textual` (all networking and HTTP calls use the Python standard library)
- **OS utilities (preinstalled on most systems):**
  - **macOS:** `system_profiler`, `arp`, `ping`
  - **Linux:** `nmcli` (NetworkManager), `ip` (or `arp`), `ping`
  - **Windows:** `netsh`, `arp`, `ping`

## Installation

```bash
pip install -r requirements.txt
# or install as a CLI command (`airdiff`):
pip install -e .
```

Run the interactive dashboard:

```bash
python wifi_dashboard.py
# or, if installed with pip install -e .:
airdiff
```

## CLI Modes & Flags

```bash
# Auto-switch baseline profile by connected SSID (output/baselines/<ssid>.json)
python wifi_dashboard.py --profile auto

# Use a named location profile (e.g. home, office)
python wifi_dashboard.py --profile home

# Single headless scan (exits with code 2 if high-priority alerts are found)
python wifi_dashboard.py --once --profile home
python wifi_dashboard.py --once --json

# Continuous headless monitor (logs to output/alerts.jsonl + optional desktop alerts)
python wifi_dashboard.py --watch --profile auto --interval 30 --notify-os
```

## Keybindings

| Key   | Action             | Description                                                                           |
| :---- | :----------------- | :------------------------------------------------------------------------------------ |
| `r`   | **Rescan**         | Trigger an immediate Wi-Fi and LAN refresh                                            |
| `b`   | **Set Baseline**   | Save current state to active baseline profile (double-press to overwrite existing)    |
| `t`   | **Trust Row**      | Incrementally trust the selected AP or LAN device without overwriting full baseline   |
| `/`   | **Filter**         | Filter Nearby Networks and LAN Devices by SSID, BSSID, IP, MAC, or vendor             |
| `Esc` | **Clear Filter**   | Clear and hide the filter bar                                                         |
| `n`   | **Alert Bell**     | Cycle alert notifications: Terminal bell → Bell + OS notification → Muted             |
| `p`   | **Pause / Resume** | Freeze or resume background polling                                                   |
| `a`   | **AI Audit**       | Run an LLM audit on the current snapshot and open the **AI Audit** tab                |
| `s`   | **Save JSON**      | Export current telemetry (plus latest AI audit) to `output/snapshot_<timestamp>.json` |
| `q`   | **Quit**           | Exit the dashboard                                                                    |

## Configuration

Configure the ping target and LLM backend with environment variables before launching:

| Variable           | Default                     | Description                                                           |
| :----------------- | :-------------------------- | :-------------------------------------------------------------------- |
| `WIFI_PING_TARGET`    | `1.1.1.1`                   | Host or IP used for continuous latency and packet-loss polling        |
| `WIFI_DNS_CHECK_HOST` | `example.com`               | Hostname resolved to detect DNS hijacking / captive-portal redirects  |
| `WIFI_NOTIFY_OS`      | `0`                         | Set to `1` to enable desktop OS notifications on high-priority alerts |
| `LLM_BASE_URL`        | `http://localhost:11434/v1` | OpenAI-compatible API base URL (Ollama, LM Studio, or cloud provider) |
| `LLM_MODEL`        | `llama3.2`                  | Model identifier sent to `/chat/completions`                          |
| `LLM_API_KEY`      | `ollama`                    | Bearer token for the LLM endpoint                                     |

**Example (local Ollama):**

```bash
ollama serve
ollama pull llama3.2
python wifi_dashboard.py
```

**Example (custom target + remote endpoint):**

```bash
export WIFI_PING_TARGET="8.8.8.8"
export LLM_BASE_URL="[https://api.example.com/v1](https://api.example.com/v1)"
export LLM_MODEL="your-model-name"
export LLM_API_KEY="your-api-key"
python wifi_dashboard.py
```

## Platform Notes

- **macOS (Sequoia 15.6+ / Tahoe):** Apple redacts SSIDs and BSSIDs in `system_profiler`. Run `./build_macos_helper.sh` once to build the local signed CoreWLAN helper (`macos_helper/AirDiffScanner.app`) and grant it **Location Services** permission when prompted. AirDiff automatically uses this helper for un-redacted SSIDs/BSSIDs and falls back to `system_profiler` if it isn't built.
- **Windows 11:** `netsh wlan` scanning requires **Location Services** to be enabled for desktop apps under **Settings → Privacy & security → Location**. Multi-BSSID networks and connected-interface detection are parsed automatically.
- **Linux:** Requires NetworkManager (`nmcli`) for Wi-Fi scanning. Uses `ip -4 neigh show` with automatic fallback to `arp -an`.
- **ARP Visibility:** LAN discovery is strictly passive and only lists peers currently present in your OS neighbor cache (router, recently contacted hosts, mDNS peers).

## Output Files

All saved artifacts are written locally to `./output/`:

- `output/baseline.json` — Stored reference state (with SHA-256 integrity hash) loaded automatically on startup for rogue-AP, ARP, DNS, and unknown-device diffing.
- `output/alerts.jsonl` — Append-only, deduplicated alert and warning timeline persisted across scans.
- `output/snapshot_YYYYMMDD_HHMMSS.json` — Point-in-time export containing nearby APs, LAN devices, network context, baseline alerts, latency stats, and the latest AI audit report.

## Privacy & Scope

This tool runs 100% locally with zero telemetry. Scan data only leaves your machine if you press `a` while `LLM_BASE_URL` is pointed at a remote API instead of a local model server. Designed strictly for defensive diagnostics, RF hygiene, and monitoring networks you own or administer.
