# Wi-Fi Live Diagnostics, LAN & Rogue-AP Monitor

A cross-platform, local-first terminal dashboard (TUI) built with Python and [Textual](https://textual.textualize.io/) for real-time Wi-Fi diagnostics, channel congestion analysis, passive LAN discovery, baseline anomaly/rogue-AP detection, and AI-assisted RF security audits.

## Features

- **Live Telemetry & Sparklines:** Real-time connected signal tracking alongside continuous ping latency, jitter, and packet loss (2-second ping interval, 15-second Wi-Fi/LAN scan interval).
- **Nearby Networks Table:** Lists nearby access points sorted by connection state and signal strength, showing SSID, BSSID, band (2.4 / 5 / 6 GHz), channel, signal, security mode, and PHY mode.
- **Passive LAN Discovery:** Reads the local OS ARP/neighbor cache to list active LAN hosts, strips broadcast/multicast noise, and distinguishes **Hardware OUI** vs. **Randomized** (locally administered) MAC addresses.
- **Baseline & Rogue-AP Diff:** Lock a known-good snapshot of your Wi-Fi and LAN environment to automatically flag:
  - Security downgrades (e.g., WPA3/WPA2 switching to Open/WEP)
  - Known SSIDs broadcasting from an unexpected BSSID (Evil Twin indicator)
  - Channel shifts and newly appearing access points
  - Unknown MAC addresses or IP changes on your local LAN
- **Channel Congestion View:** Per-band channel occupancy bars (2.4 GHz, 5 GHz, 6 GHz) with quick flags for Open, WEP, or TKIP networks.
- **AI-Powered RF & Security Audit:** Sends the live RF, LAN, latency, and baseline-diff snapshot to any OpenAI-compatible LLM endpoint (defaults to local [Ollama](https://ollama.com/)) and renders a structured Markdown audit inside the dashboard.

## Requirements

- **Python 3.9+**
- **Dependencies:** `textual` (all networking and HTTP calls use the Python standard library)
- **OS utilities (preinstalled on most systems):**
  - **macOS:** `system_profiler`, `arp`, `ping`
  - **Linux:** `nmcli` (NetworkManager), `ip` (or `arp`), `ping`
  - **Windows:** `netsh`, `arp`, `ping`

## Installation

```bash
pip install textual
```

Run the dashboard:

```bash
python wifi_dashboard.py
```

## Keybindings

| Key | Action             | Description                                                                           |
| :-- | :----------------- | :------------------------------------------------------------------------------------ |
| `r` | **Rescan**         | Trigger an immediate Wi-Fi and LAN refresh                                            |
| `b` | **Set Baseline**   | Save current APs and LAN devices to `output/baseline.json`                            |
| `p` | **Pause / Resume** | Freeze or resume background polling                                                   |
| `a` | **AI Audit**       | Run an LLM audit on the current snapshot and open the **AI Audit** tab                |
| `s` | **Save JSON**      | Export current telemetry (plus latest AI audit) to `output/snapshot_<timestamp>.json` |
| `q` | **Quit**           | Exit the dashboard                                                                    |

## Configuration

Configure the ping target and LLM backend with environment variables before launching:

| Variable           | Default                     | Description                                                           |
| :----------------- | :-------------------------- | :-------------------------------------------------------------------- |
| `WIFI_PING_TARGET` | `1.1.1.1`                   | Host or IP used for continuous latency and packet-loss polling        |
| `LLM_BASE_URL`     | `http://localhost:11434/v1` | OpenAI-compatible API base URL (Ollama, LM Studio, or cloud provider) |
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

- **macOS:** Uses `system_profiler SPAirPortDataType -json` (compatible with macOS Sonoma 14.4+ where the legacy `airport` CLI was removed). If SSIDs or BSSIDs show as `<redacted>`, grant your terminal app **Location Services** permission in **System Settings → Privacy & Security → Location Services**.
- **Windows 11:** `netsh wlan` scanning requires **Location Services** to be enabled for desktop apps under **Settings → Privacy & security → Location**.
- **Linux:** Requires NetworkManager (`nmcli`) for Wi-Fi scanning. Uses `ip -4 neigh show` with automatic fallback to `arp -an`.
- **ARP Visibility:** LAN discovery is strictly passive and only lists peers currently present in your OS neighbor cache (router, recently contacted hosts, mDNS peers).

## Output Files

All saved artifacts are written locally to `./output/`:

- `output/baseline.json` — Stored reference state loaded automatically on startup for rogue-AP and unknown-device diffing.
- `output/snapshot_YYYYMMDD_HHMMSS.json` — Point-in-time export containing nearby APs, LAN devices, baseline alerts, latency stats, and the latest AI audit report.

## Privacy & Scope

This tool runs 100% locally with zero telemetry. Scan data only leaves your machine if you press `a` while `LLM_BASE_URL` is pointed at a remote API instead of a local model server. Designed strictly for defensive diagnostics, RF hygiene, and monitoring networks you own or administer.
