from __future__ import annotations

import tempfile
import ipaddress
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import urllib.request
import socket
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Markdown,
    Sparkline,
    Static,
    TabbedContent,
    TabPane,
)

OS_NAME = platform.system().lower()
OUTPUT_DIR = Path("output")
OUTPUT_DIR.mkdir(exist_ok=True)
BASELINE_PATH = OUTPUT_DIR / "baseline.json"
MACOS_HELPER_APP = Path(__file__).resolve().parent / "macos_helper" / "AirDiffScanner.app"
PING_TARGET = os.getenv("WIFI_PING_TARGET", "1.1.1.1")


@dataclass
class NetworkInfo:
    ssid: str
    bssid: str = "Unknown"
    channel: str = "Unknown"
    band: str = "Unknown"
    signal_raw: str = "Unknown"
    signal_pct: Optional[int] = None
    security: str = "Unknown"
    phy_mode: str = "Unknown"
    connected: bool = False


@dataclass
class LanDevice:
    ip: str
    mac: str
    hostname: str = "—"
    interface: str = "Unknown"
    state: str = "Active"
    mac_type: str = "Hardware OUI"


def run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str, str]:
    if not shutil.which(cmd[0]):
        return -1, "", f"Missing binary: {cmd[0]}"
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout, proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", f"Timed out after {timeout}s"
    except OSError as exc:
        return -1, "", str(exc)


def dbm_to_pct(dbm: int) -> int:
    return max(0, min(100, int((dbm + 90) * (100 / 60))))


def parse_channel_band(raw: str) -> tuple[str, str]:
    match = re.search(r"(\d+)", raw)
    if not match:
        return raw or "Unknown", "Unknown"
    ch = int(match.group(1))
    if "6GHz" in raw or "6 GHz" in raw:
        band = "6 GHz"
    elif "5GHz" in raw or "5 GHz" in raw or ch >= 32:
        band = "5 GHz"
    elif 1 <= ch <= 14:
        band = "2.4 GHz"
    else:
        band = "Unknown"
    return str(ch), band


def parse_signal(raw: str) -> Optional[int]:
    if not raw:
        return None
    pct_match = re.search(r"(\d+)\s*%", raw)
    if pct_match:
        return max(0, min(100, int(pct_match.group(1))))
    dbm_match = re.search(r"(-\d+)", raw)
    if dbm_match:
        return dbm_to_pct(int(dbm_match.group(1)))
    return None


def normalize_mac(raw: str) -> Optional[str]:
    cleaned = raw.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6:
        return None
    try:
        octets = [f"{int(p, 16):02x}" for p in parts]
    except ValueError:
        return None
    return ":".join(octets)


def classify_mac(mac: str) -> str:
    # Bit 1 (0x02) of first octet = Locally Administered Address (MAC randomization)
    first_octet = int(mac.split(":")[0], 16)
    return "Randomized" if (first_octet & 0x02) else "Hardware OUI"


def is_unicast_lan_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback or str(addr) == "255.255.255.255":
        return False
    # Filter common /24 broadcast suffix
    if str(addr).endswith(".255"):
        return False
    return True


def security_rank(sec: str) -> int:
    s = sec.lower()
    if "wpa3" in s or "sae" in s:
        return 4
    if "wpa2" in s or "rsn" in s:
        return 3
    if "wpa" in s:
        return 2
    if "wep" in s:
        return 1
    if "open" in s or "none" in s:
        return 0
    return -1


# ========================================
# Cross-Platform Wi-Fi Scanners
# ========================================

def format_security(raw: str) -> str:
    if not raw or raw == "Unknown":
        return "Unknown"
    mapping = {
        "spairport_security_mode_none": "Open",
        "spairport_security_mode_wep": "WEP",
        "spairport_security_mode_wpa_personal": "WPA Personal",
        "spairport_security_mode_wpa_personal_mixed": "WPA/WPA2",
        "spairport_security_mode_wpa2_personal": "WPA2 Personal",
        "spairport_security_mode_wpa2_personal_mixed": "WPA2 Mixed",
        "spairport_security_mode_wpa3_personal": "WPA3 Personal",
        "spairport_security_mode_wpa3_transition": "WPA2/WPA3",
        "pairport_security_mode_wpa3_transition": "WPA2/WPA3",
        "spairport_security_mode_wpa2_enterprise": "WPA2 Enterprise",
        "spairport_security_mode_wpa3_enterprise": "WPA3 Enterprise",
    }
    key = raw.strip().lower()
    if key in mapping:
        return mapping[key]
    cleaned = re.sub(r"^s?pairport_security_mode_", "", key)
    return cleaned.replace("_", " ").upper() if cleaned != key else raw


def _scan_macos_corewlan() -> tuple[Optional[list[NetworkInfo]], Optional[str]]:
    if not MACOS_HELPER_APP.exists():
        return None, None

    with tempfile.NamedTemporaryFile(prefix="airdiff_", suffix=".json", delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        code, _, err = run_cmd(
            ["open", "-W", "-g", "-n", str(MACOS_HELPER_APP), "--args", "--out", str(tmp_path)],
            timeout=25,
        )
        if code != 0 or not tmp_path.exists() or tmp_path.stat().st_size == 0:
            return None, err or "AirDiffScanner helper produced no output"

        payload = json.loads(tmp_path.read_text(encoding="utf-8"))
        if payload.get("error"):
            return None, str(payload["error"])

        networks: list[NetworkInfo] = []
        for item in payload.get("networks", []):
            rssi = item.get("rssi")
            noise = item.get("noise")
            if isinstance(rssi, int) and isinstance(noise, int):
                sig_raw = f"{rssi} dBm / {noise} dBm"
                sig_pct = dbm_to_pct(rssi)
            else:
                sig_raw = "Unknown"
                sig_pct = None

            ch = item.get("channel")
            ch_str = str(ch) if isinstance(ch, int) and ch > 0 else "Unknown"
            networks.append(
                NetworkInfo(
                    ssid=str(item.get("ssid") or "<hidden>"),
                    bssid=str(item.get("bssid") or "unknown").lower(),
                    channel=ch_str,
                    band=str(item.get("band") or "Unknown"),
                    signal_raw=sig_raw,
                    signal_pct=sig_pct,
                    security=format_security(str(item.get("security") or "Unknown")),
                    phy_mode=str(item.get("phy_mode") or "Unknown"),
                    connected=bool(item.get("connected", False)),
                )
            )
        return networks, None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Helper parse error: {exc}"
    finally:
        tmp_path.unlink(missing_ok=True)


def scan_macos() -> tuple[list[NetworkInfo], Optional[str]]:
    # 1. Prefer local CoreWLAN helper bundle for un-redacted SSIDs & BSSIDs
    helper_nets, _ = _scan_macos_corewlan()
    if helper_nets is not None:
        return helper_nets, None

    # 2. Fallback to system_profiler (redacted on Sequoia 15.6+ / Tahoe)
    code, out, err = run_cmd(["system_profiler", "SPAirPortDataType", "-json"], timeout=30)
    if code != 0 or not out:
        return [], err or "SPAirPortDataType failed"

    networks: list[NetworkInfo] = []
    try:
        data = json.loads(out)
        for entry in data.get("SPAirPortDataType", []):
            for iface in entry.get("spairport_airport_interfaces", []):
                current = iface.get("spairport_current_network_information")
                if isinstance(current, dict):
                    ch, band = parse_channel_band(str(current.get("spairport_network_channel", "")))
                    sig_raw = str(current.get("spairport_signal_noise", "Unknown"))
                    if not (ch == "Unknown" and sig_raw == "Unknown"):
                        networks.append(
                            NetworkInfo(
                                ssid=current.get("_name", "<hidden>"),
                                bssid=str(current.get("spairport_network_bssid", "unknown")).lower(),
                                channel=ch,
                                band=band,
                                signal_raw=sig_raw,
                                signal_pct=parse_signal(sig_raw),
                                security=format_security(str(current.get("spairport_security_mode", "Unknown"))),
                                phy_mode=str(current.get("spairport_network_phymode", "Unknown")),
                                connected=True,
                            )
                        )
                for net in iface.get("spairport_airport_other_local_wireless_networks", []):
                    ch, band = parse_channel_band(str(net.get("spairport_network_channel", "")))
                    sig_raw = str(net.get("spairport_signal_noise", "Unknown"))
                    if ch == "Unknown" and sig_raw == "Unknown":
                        continue
                    networks.append(
                        NetworkInfo(
                            ssid=net.get("_name", "<hidden>"),
                            bssid=str(net.get("spairport_network_bssid", "unknown")).lower(),
                            channel=ch,
                            band=band,
                            signal_raw=sig_raw,
                            signal_pct=parse_signal(sig_raw),
                            security=format_security(str(net.get("spairport_security_mode", "Unknown"))),
                            phy_mode=str(net.get("spairport_network_phymode", "Unknown")),
                            connected=False,
                        )
                    )
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        return [], f"Parse error: {exc}"
    return networks, None


def scan_linux() -> tuple[list[NetworkInfo], Optional[str]]:
    cmd = [
        "nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
        "dev", "wifi", "list", "--rescan", "yes",
    ]
    code, out, err = run_cmd(cmd)
    if code != 0:
        return [], err or "nmcli scan failed"

    networks: list[NetworkInfo] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = [p.replace(r"\:", ":") for p in re.split(r"(?<!\\):", line)]
        if len(parts) < 6:
            continue
        in_use, ssid, bssid, chan, sig, sec = parts[:6]
        ch, band = parse_channel_band(chan)
        sig_raw = f"{sig}%" if sig else "Unknown"
        networks.append(
            NetworkInfo(
                ssid=ssid or "<hidden>",
                bssid=normalize_mac(bssid) or "Unknown",
                channel=ch,
                band=band,
                signal_raw=sig_raw,
                signal_pct=int(sig) if sig.isdigit() else None,
                security=sec or "Open",
                connected=(in_use.strip() == "*"),
            )
        )
    return networks, None


def scan_windows() -> tuple[list[NetworkInfo], Optional[str]]:
    code, out, err = run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"])
    if code != 0:
        return [], err or "netsh failed (check Location Services)"

    networks: list[NetworkInfo] = []
    current: Optional[NetworkInfo] = None
    for raw_line in out.splitlines():
        line = raw_line.strip()
        if re.match(r"^SSID\s+\d+\s*:", line):
            if current:
                networks.append(current)
            ssid = line.split(":", 1)[1].strip() or "<hidden>"
            current = NetworkInfo(ssid=ssid)
        elif current and ":" in line:
            key, val = [x.strip() for x in line.split(":", 1)]
            k = key.lower()
            if "authentication" in k:
                current.security = val
            elif re.match(r"^bssid\s+\d+$", k) and current.bssid == "Unknown":
                current.bssid = normalize_mac(val) or val.lower()
            elif k == "signal" and current.signal_raw == "Unknown":
                current.signal_raw = val
                current.signal_pct = parse_signal(val)
            elif k == "channel" and current.channel == "Unknown":
                current.channel, current.band = parse_channel_band(val)
            elif "radio type" in k and current.phy_mode == "Unknown":
                current.phy_mode = val
    if current:
        networks.append(current)
    return networks, None


def scan_wifi() -> tuple[list[NetworkInfo], Optional[str]]:
    if OS_NAME == "darwin":
        return scan_macos()
    if OS_NAME == "linux":
        return scan_linux()
    if OS_NAME == "windows":
        return scan_windows()
    return [], f"Unsupported OS: {OS_NAME}"


# ========================================
# Cross-Platform LAN Discovery (ARP/Neigh)
# ========================================
def scan_lan_devices() -> tuple[list[LanDevice], Optional[str]]:
    devices: dict[tuple[str, str], LanDevice] = {}

    if OS_NAME == "linux" and shutil.which("ip"):
        code, out, err = run_cmd(["ip", "-4", "neigh", "show"], timeout=10)
        if code != 0:
            return [], err or "ip neigh failed"
        for line in out.splitlines():
            m = re.match(
                r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]+)\s+(\S+)",
                line.strip(),
            )
            if not m:
                continue
            ip_s, iface, mac_raw, state = m.groups()
            mac = normalize_mac(mac_raw)
            if not mac or mac == "ff:ff:ff:ff:ff:ff" or not is_unicast_lan_ip(ip_s):
                continue
            devices[(ip_s, mac)] = LanDevice(
                ip=ip_s, mac=mac, interface=iface, state=state, mac_type=classify_mac(mac)
            )
        return sorted(devices.values(), key=lambda d: ipaddress.IPv4Address(d.ip)), None

    if OS_NAME == "windows":
        code, out, err = run_cmd(["arp", "-a"], timeout=10)
        if code != 0:
            return [], err or "arp -a failed"
        current_iface = "Unknown"
        for line in out.splitlines():
            s = line.strip()
            if s.lower().startswith("interface:"):
                current_iface = s.split(":", 1)[1].split("---")[0].strip()
                continue
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)", s)
            if not m:
                continue
            ip_s, mac_raw, state = m.groups()
            mac = normalize_mac(mac_raw)
            if not mac or mac == "ff:ff:ff:ff:ff:ff" or not is_unicast_lan_ip(ip_s):
                continue
            devices[(ip_s, mac)] = LanDevice(
                ip=ip_s, mac=mac, interface=current_iface, state=state, mac_type=classify_mac(mac)
            )
        return sorted(devices.values(), key=lambda d: ipaddress.IPv4Address(d.ip)), None

    # macOS & Linux fallback via `arp -an`
    code, out, err = run_cmd(["arp", "-an"], timeout=10)
    if code != 0:
        return [], err or "arp -an failed"
    for line in out.splitlines():
        m = re.search(
            r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)",
            line,
        )
        if not m:
            continue
        ip_s, mac_raw, iface = m.groups()
        mac = normalize_mac(mac_raw)
        if not mac or mac == "ff:ff:ff:ff:ff:ff" or not is_unicast_lan_ip(ip_s):
            continue
        state = "Permanent" if "permanent" in line.lower() else "Active"
        devices[(ip_s, mac)] = LanDevice(
            ip=ip_s, mac=mac, interface=iface, state=state, mac_type=classify_mac(mac)
        )
    return sorted(devices.values(), key=lambda d: ipaddress.IPv4Address(d.ip)), None

_HOSTNAME_CACHE: dict[str, str] = {}


def _resolve_one(ip: str) -> tuple[str, str]:
    if ip in _HOSTNAME_CACHE:
        return ip, _HOSTNAME_CACHE[ip]
    try:
        name = socket.gethostbyaddr(ip)[0].rstrip(".")
    except (socket.herror, socket.gaierror, OSError):
        name = "—"
    _HOSTNAME_CACHE[ip] = name
    return ip, name


def resolve_lan_hostnames(devices: list[LanDevice]) -> None:
    if not devices:
        return
    with ThreadPoolExecutor(max_workers=min(16, len(devices))) as pool:
        results = dict(pool.map(_resolve_one, [d.ip for d in devices]))
    for d in devices:
        d.hostname = results.get(d.ip, "—")

def ping_once(host: str) -> Optional[float]:
    if OS_NAME == "windows":
        cmd = ["ping", "-n", "1", "-w", "1500", host]
    elif OS_NAME == "darwin":
        cmd = ["ping", "-c", "1", "-W", "1500", host]
    else:
        cmd = ["ping", "-c", "1", "-W", "2", host]

    code, out, _ = run_cmd(cmd, timeout=4)
    if code != 0:
        return None
    match = re.search(r"time[=<]\s*([\d.]+)\s*ms", out)
    return float(match.group(1)) if match else None


# ========================================
# Baseline Diff & Congestion Rendering
# ========================================
def compute_baseline_diff(
    baseline: Optional[dict],
    live_nets: list[NetworkInfo],
    live_lan: list[LanDevice],
) -> dict:
    if not baseline:
        return {"has_baseline": False, "alerts": [], "warnings": [], "info": []}

    base_nets = baseline.get("networks", [])
    base_lan = baseline.get("lan_devices", [])

    alerts: list[str] = []    # High-priority (Evil Twin / downgrade / unknown device)
    warnings: list[str] = []  # Medium-priority (new AP / channel shift)
    info: list[str] = []      # Missing APs

    redacted_only = all(n.ssid in ("<redacted>", "<hidden>") for n in live_nets) if live_nets else False

    # Index baseline networks by SSID and BSSID
    base_by_ssid: dict[str, list[dict]] = {}
    base_bssids: set[str] = set()
    for bn in base_nets:
        ssid = bn.get("ssid", "")
        bssid = bn.get("bssid", "unknown").lower()
        base_by_ssid.setdefault(ssid, []).append(bn)
        if bssid not in ("", "unknown", "<redacted>"):
            base_bssids.add(bssid)

    seen_base_ssids: set[str] = set()
    for n in live_nets:
        if n.ssid in ("<redacted>",):
            continue
        if n.ssid in base_by_ssid:
            seen_base_ssids.add(n.ssid)
            ref_entries = base_by_ssid[n.ssid]
            ref_bssids = {r.get("bssid", "unknown").lower() for r in ref_entries} - {"", "unknown", "<redacted>"}
            ref_channels = {str(r.get("channel", "Unknown")) for r in ref_entries}
            max_ref_sec = max((security_rank(r.get("security", "")) for r in ref_entries), default=-1)
            cur_sec = security_rank(n.security)

            # 1. Security downgrade check
            if max_ref_sec >= 2 and 0 <= cur_sec < max_ref_sec:
                alerts.append(
                    f"SECURITY DOWNGRADE on '{n.ssid}' (Ch {n.channel}): "
                    f"now '{n.security}' (baseline had stronger encryption)"
                )

            # 2. Unexpected BSSID for known SSID (possible Evil Twin / rogue AP)
            if ref_bssids and n.bssid not in ("unknown", "<redacted>", "") and n.bssid not in ref_bssids:
                alerts.append(
                    f"NEW BSSID for known SSID '{n.ssid}': {n.bssid} on Ch {n.channel} "
                    f"(baseline BSSIDs: {', '.join(sorted(ref_bssids))})"
                )

            # 3. Channel shift check
            if n.channel != "Unknown" and ref_channels and n.channel not in ref_channels:
                warnings.append(
                    f"Channel shift on '{n.ssid}': moved from Ch {', '.join(sorted(ref_channels))} -> Ch {n.channel}"
                )
        else:
            warnings.append(
                f"New AP detected: '{n.ssid}' ({n.band}, Ch {n.channel}, {n.security}, BSSID {n.bssid})"
            )

    for b_ssid in sorted(base_by_ssid):
        if b_ssid not in ("<redacted>",) and b_ssid not in seen_base_ssids:
            info.append(f"Baseline AP currently not visible: '{b_ssid}'")

    # Compare LAN devices by MAC address
    base_macs = {d.get("mac", "").lower(): d for d in base_lan if d.get("mac")}
    for d in live_lan:
        if d.mac not in base_macs:
            alerts.append(
                f"NEW LAN DEVICE: {d.ip} ({d.mac} • {d.mac_type}) on {d.interface}"
            )
        elif base_macs[d.mac].get("ip") != d.ip:
            warnings.append(
                f"LAN IP changed for {d.mac}: {base_macs[d.mac].get('ip')} -> {d.ip}"
            )

    if redacted_only:
        warnings.append(
            "macOS Location Services is redacting SSIDs; grant Terminal Location access for full rogue-AP matching."
        )

    return {
        "has_baseline": True,
        "baseline_saved_at": baseline.get("saved_at", "Unknown"),
        "alerts": alerts,
        "warnings": warnings,
        "info": info,
    }


def render_baseline_text(diff: dict) -> str:
    if not diff.get("has_baseline"):
        return (
            "[bold yellow]No baseline saved yet.[/bold yellow]\n\n"
            "Press [bold cyan]b[/bold cyan] once your initial scan completes to save "
            f"[dim]{BASELINE_PATH}[/dim].\n"
            "Future scans will automatically flag:\n"
            "• Security downgrades (e.g., WPA3/WPA2 → Open)\n"
            "• Known SSIDs broadcasting from an unexpected BSSID (Evil Twin indicator)\n"
            "• New nearby APs or channel changes\n"
            "• Unknown MAC addresses appearing on your local LAN"
        )

    lines = [f"[dim]Baseline saved: {diff['baseline_saved_at']} ({BASELINE_PATH})[/dim]\n"]

    if diff["alerts"]:
        lines.append(f"[bold red]HIGH-PRIORITY ALERTS ({len(diff['alerts'])})[/bold red]")
        for item in diff["alerts"]:
            lines.append(f"  [red]▲[/red] {item}")
        lines.append("")
    else:
        lines.append("[bold green]✓ No high-priority rogue-AP or unknown-device alerts.[/bold green]\n")

    if diff["warnings"]:
        lines.append(f"[bold yellow]CHANGES & WARNINGS ({len(diff['warnings'])})[/bold yellow]")
        for item in diff["warnings"]:
            lines.append(f"  [yellow]•[/yellow] {item}")
        lines.append("")

    if diff["info"]:
        lines.append(f"[bold cyan]NOT CURRENTLY SEEN ({len(diff['info'])})[/bold cyan]")
        for item in diff["info"][:15]:
            lines.append(f"  [dim]-[/dim] {item}")

    return "\n".join(lines)


def render_congestion_text(networks: list[NetworkInfo]) -> str:
    if not networks:
        return "No scan data yet."

    by_band: dict[str, Counter[str]] = {"2.4 GHz": Counter(), "5 GHz": Counter(), "6 GHz": Counter()}
    for n in networks:
        if n.band in by_band and n.channel != "Unknown":
            by_band[n.band][n.channel] += 1

    lines: list[str] = []
    for band, counts in by_band.items():
        if not counts:
            continue
        lines.append(f"[bold cyan]{band}[/bold cyan]")
        for ch, cnt in sorted(counts.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999):
            bar = "█" * min(cnt * 2, 30)
            color = "red" if cnt >= 5 else "yellow" if cnt >= 3 else "green"
            lines.append(f"  Ch {ch:>3} │ [{color}]{bar}[/{color}] ({cnt} AP{'s' if cnt != 1 else ''})")
        lines.append("")

    weak = [n.ssid for n in networks if any(k in n.security.lower() for k in ("open", "none", "wep", "tkip"))]
    if weak:
        lines.append(f"[bold red]Weak/Open APs detected:[/bold red] {', '.join(weak[:8])}")
    else:
        lines.append("[bold green]No Open/WEP/TKIP networks detected in current scan.[/bold green]")

    return "\n".join(lines)


# ========================================
# Textual Live Dashboard App
# ========================================
class WifiDashboard(App):
    TITLE = "Wi-Fi Live Diagnostics, LAN & Rogue-AP Monitor"
    SUB_TITLE = f"{platform.system()} • Target: {PING_TARGET}"

    CSS = """
    Screen {
        layout: vertical;
    }
    #top-metrics {
        height: 9;
        margin: 0 1;
    }
    .metric-card {
        width: 1fr;
        border: round $accent;
        padding: 0 1;
        margin: 0 1 0 0;
    }
    .metric-card:last-child {
        margin-right: 0;
    }
    .metric-title {
        color: $text-muted;
        text-style: bold;
    }
    .metric-value {
        height: 2;
        content-align: left middle;
    }
    Sparkline {
        height: 3;
    }
    #signal-spark > .sparkline--max-color {
        color: $success;
    }
    #latency-spark > .sparkline--max-color {
        color: $warning;
    }
    TabbedContent {
        height: 1fr;
        margin: 0 1;
    }
    DataTable {
        height: 1fr;
    }
    #congestion-box, #baseline-box, #ai-scroll {
        padding: 1 2;
        height: 1fr;
    }
    """

    BINDINGS = [
        ("r", "rescan", "Rescan"),
        ("b", "save_baseline", "Set Baseline"),
        ("p", "toggle_pause", "Pause/Resume"),
        ("a", "run_ai_audit", "AI Audit"),
        ("s", "save_snapshot", "Save JSON"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.paused = False
        self.scanning = False
        self.pinging = False
        self.ai_running = False
        self.networks: list[NetworkInfo] = []
        self.lan_devices: list[LanDevice] = []
        self.baseline: Optional[dict] = self._load_baseline()
        self.last_diff: dict = {"has_baseline": bool(self.baseline), "alerts": [], "warnings": [], "info": []}
        self.signal_history: deque[float] = deque(maxlen=40)
        self.latency_history: deque[float] = deque(maxlen=40)
        self.ping_sent = 0
        self.ping_lost = 0
        self.last_ai_report = ""

    def _load_baseline(self) -> Optional[dict]:
        if not BASELINE_PATH.exists():
            return None
        try:
            return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="top-metrics"):
            with Vertical(classes="metric-card"):
                yield Static("CONNECTED SIGNAL", classes="metric-title")
                yield Static("Waiting for scan...", id="signal-label", classes="metric-value")
                yield Sparkline([], id="signal-spark", summary_function=max)
            with Vertical(classes="metric-card"):
                yield Static(f"LATENCY ({PING_TARGET})", classes="metric-title")
                yield Static("Measuring...", id="latency-label", classes="metric-value")
                yield Sparkline([], id="latency-spark", summary_function=max)
            with Vertical(classes="metric-card"):
                yield Static("ENVIRONMENT & ALERTS", classes="metric-title")
                yield Static("Initializing...", id="env-label", classes="metric-value")
                yield Static("Press [bold]b[/bold] baseline • [bold]a[/bold] AI audit", id="alert-label")

        with TabbedContent(initial="tab-networks"):
            with TabPane("Nearby Networks", id="tab-networks"):
                yield DataTable(id="net-table")
            with TabPane("LAN Devices", id="tab-lan"):
                yield DataTable(id="lan-table")
            with TabPane("Baseline Diff", id="tab-baseline"):
                with VerticalScroll():
                    yield Static(render_baseline_text(self.last_diff), id="baseline-box")
            with TabPane("Channel Congestion", id="tab-congestion"):
                with VerticalScroll():
                    yield Static("Scanning channels...", id="congestion-box")
            with TabPane("AI Audit", id="tab-ai"):
                with VerticalScroll(id="ai-scroll"):
                    yield Markdown(
                        "Press **`a`** to run a defensive RF, LAN & baseline anomaly audit.",
                        id="ai-markdown",
                    )
        yield Footer()

    def on_mount(self) -> None:
        net_table = self.query_one("#net-table", DataTable)
        net_table.cursor_type = "row"
        net_table.zebra_stripes = True
        net_table.add_columns("Use", "SSID", "BSSID", "Band", "Ch", "Signal", "Security", "PHY")

        lan_table = self.query_one("#lan-table", DataTable)
        lan_table.cursor_type = "row"
        lan_table.zebra_stripes = True
        lan_table.add_columns("Status", "Name", "IP Address", "MAC Address", "MAC Type", "Interface", "State")
        self.trigger_scan()
        self.trigger_ping()
        self.set_interval(2.0, self._ping_tick)
        self.set_interval(15.0, self._scan_tick)

    def _ping_tick(self) -> None:
        if not self.paused and not self.pinging:
            self.trigger_ping()

    def _scan_tick(self) -> None:
        if not self.paused and not self.scanning:
            self.trigger_scan()

    # ---------- Actions ----------
    def action_rescan(self) -> None:
        if self.scanning:
            self.notify("Scan already in progress.")
            return
        self.notify("Rescanning Wi-Fi & LAN...")
        self.trigger_scan()

    def action_save_baseline(self) -> None:
        if not self.networks and not self.lan_devices:
            self.notify("Wait for initial scan before setting baseline.", severity="warning")
            return
        self.baseline = {
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "os": OS_NAME,
            "networks": [asdict(n) for n in self.networks],
            "lan_devices": [asdict(d) for d in self.lan_devices],
        }
        BASELINE_PATH.write_text(json.dumps(self.baseline, indent=2), encoding="utf-8")
        self._refresh_baseline_views()
        self.notify(f"Baseline saved ({len(self.networks)} APs, {len(self.lan_devices)} LAN devices).")

    def action_toggle_pause(self) -> None:
        self.paused = not self.paused
        state = "Paused" if self.paused else "Resumed"
        self.sub_title = f"{platform.system()} • Target: {PING_TARGET} • {state}"
        self.notify(f"Live polling {state.lower()}.")

    def action_save_snapshot(self) -> None:
        if not self.networks and not self.lan_devices:
            self.notify("Nothing to save yet.", severity="warning")
            return
        path = OUTPUT_DIR / f"snapshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        payload = self._build_snapshot()
        if self.last_ai_report:
            payload["ai_audit"] = self.last_ai_report
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self.notify(f"Saved {path}")

    def action_run_ai_audit(self) -> None:
        if self.ai_running:
            self.notify("AI audit is already running.")
            return
        if not self.networks and not self.lan_devices:
            self.notify("Wait for initial scan first.", severity="warning")
            return
        self.query_one(TabbedContent).active = "tab-ai"
        self.query_one("#ai-markdown", Markdown).update("*Running AI audit against live snapshot...*")
        self.run_ai_worker()

    def _build_snapshot(self) -> dict:
        rtts = list(self.latency_history)
        loss_pct = round((self.ping_lost / self.ping_sent) * 100, 1) if self.ping_sent else 0.0
        return {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "os": OS_NAME,
            "networks": [asdict(n) for n in self.networks],
            "lan_devices": [asdict(d) for d in self.lan_devices],
            "baseline_diff": self.last_diff,
            "latency": {
                "target": PING_TARGET,
                "samples": len(rtts),
                "avg_ms": round(statistics.mean(rtts), 2) if rtts else None,
                "jitter_ms": round(statistics.stdev(rtts), 2) if len(rtts) > 1 else 0.0,
                "packet_loss_pct": loss_pct,
            },
        }

    # ---------- Background Workers ----------
    @work(thread=True)
    def trigger_scan(self) -> None:
        self.scanning = True
        try:
            nets, net_err = scan_wifi()
            lan, lan_err = scan_lan_devices()
            if not lan_err:
                resolve_lan_hostnames(lan)
            self.call_from_thread(self._apply_scan_results, nets, net_err, lan, lan_err)
        finally:
            self.scanning = False

    def _apply_scan_results(
        self,
        nets: list[NetworkInfo],
        net_err: Optional[str],
        lan: list[LanDevice],
        lan_err: Optional[str],
    ) -> None:
        if net_err:
            self.notify(f"Wi-Fi scan: {net_err}", severity="error")
        else:
            nets.sort(key=lambda n: (not n.connected, -(n.signal_pct or -1)))
            self.networks = nets

            net_table = self.query_one("#net-table", DataTable)
            net_table.clear()
            for n in nets:
                net_table.add_row(
                    "●" if n.connected else "",
                    n.ssid,
                    n.bssid,
                    n.band,
                    n.channel,
                    n.signal_raw,
                    n.security,
                    n.phy_mode,
                )

            connected = next((n for n in nets if n.connected), None)
            if connected:
                if connected.signal_pct is not None:
                    self.signal_history.append(float(connected.signal_pct))
                    self.query_one("#signal-spark", Sparkline).data = list(self.signal_history)
                self.query_one("#signal-label", Static).update(
                    f"[bold green]{connected.ssid}[/bold green] • {connected.signal_raw} (Ch {connected.channel})"
                )
            else:
                self.query_one("#signal-label", Static).update("[yellow]Not connected / info hidden[/yellow]")

            self.query_one("#congestion-box", Static).update(render_congestion_text(nets))

        if lan_err:
            self.notify(f"LAN scan: {lan_err}", severity="warning")
        else:
            self.lan_devices = lan

        self._refresh_baseline_views()

    def _refresh_baseline_views(self) -> None:
        self.last_diff = compute_baseline_diff(self.baseline, self.networks, self.lan_devices)
        self.query_one("#baseline-box", Static).update(render_baseline_text(self.last_diff))

        # Populate LAN table with baseline status
        base_macs = (
            {d.get("mac", "").lower() for d in self.baseline.get("lan_devices", [])}
            if self.baseline
            else None
        )
        lan_table = self.query_one("#lan-table", DataTable)
        lan_table.clear()
        for d in self.lan_devices:
            if base_macs is None:
                status = "[dim]—[/dim]"
            elif d.mac in base_macs:
                status = "[green]Known[/green]"
            else:
                status = "[bold red]NEW[/bold red]"
            lan_table.add_row(status, d.hostname, d.ip, d.mac, d.mac_type, d.interface, d.state)
        # Update top summary card
        bands = Counter(n.band for n in self.networks)
        now_str = datetime.now().strftime("%H:%M:%S")
        self.query_one("#env-label", Static).update(
            f"[bold cyan]{len(self.networks)} APs[/bold cyan] "
            f"(2.4G:{bands['2.4 GHz']} 5G:{bands['5 GHz']} 6G:{bands['6 GHz']}) • "
            f"[bold magenta]{len(self.lan_devices)} LAN[/bold magenta]\n"
            f"[dim]Last scan: {now_str}[/dim]"
        )

        alert_lbl = self.query_one("#alert-label", Static)
        if not self.baseline:
            alert_lbl.update("[dim]No baseline • press [bold]b[/bold] to lock current state[/dim]")
        elif self.last_diff["alerts"]:
            alert_lbl.update(
                f"[bold red]▲ {len(self.last_diff['alerts'])} alert(s)[/bold red] • "
                f"[yellow]{len(self.last_diff['warnings'])} warning(s)[/yellow]"
            )
        elif self.last_diff["warnings"]:
            alert_lbl.update(f"[yellow]{len(self.last_diff['warnings'])} change(s) vs baseline[/yellow]")
        else:
            alert_lbl.update("[bold green]✓ Matches baseline[/bold green]")

    @work(thread=True)
    def trigger_ping(self) -> None:
        self.pinging = True
        try:
            rtt = ping_once(PING_TARGET)
            self.call_from_thread(self._apply_ping_result, rtt)
        finally:
            self.pinging = False

    def _apply_ping_result(self, rtt: Optional[float]) -> None:
        self.ping_sent += 1
        if rtt is None:
            self.ping_lost += 1
        else:
            self.latency_history.append(rtt)

        loss = (self.ping_lost / self.ping_sent) * 100
        if self.latency_history:
            latest = self.latency_history[-1]
            jitter = statistics.stdev(self.latency_history) if len(self.latency_history) > 1 else 0.0
            self.query_one("#latency-spark", Sparkline).data = list(self.latency_history)
            self.query_one("#latency-label", Static).update(
                f"[bold yellow]{latest:.1f} ms[/bold yellow]  "
                f"jitter {jitter:.1f} ms • loss {loss:.1f}%"
            )
        else:
            self.query_one("#latency-label", Static).update(f"[red]Timeout (loss {loss:.1f}%)[/red]")

    @work(thread=True)
    def run_ai_worker(self) -> None:
        self.ai_running = True
        base_url = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
        api_key = os.getenv("LLM_API_KEY", "ollama")
        model = os.getenv("LLM_MODEL", "llama3.2")
        snapshot = self._build_snapshot()

        prompt = (
            "You are a wireless and LAN security engineer performing a defensive audit.\n"
            "Analyze this live telemetry snapshot concisely in Markdown:\n"
            "1. **Rogue-AP & Baseline Anomalies:** Review any alerts, security downgrades, new BSSIDs, or unknown LAN devices.\n"
            "2. **Channel Congestion:** Identify crowded channels and suggest cleaner alternatives.\n"
            "3. **Security Posture:** Flag weak/open Wi-Fi security modes and notable LAN device patterns.\n"
            "4. **Link Stability & Top 3 Fixes:** Summarize latency/signal health and the 3 highest-impact improvements.\n\n"
            f"```json\n{json.dumps(snapshot, indent=2)}\n```"
        )

        payload = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            f"{base_url}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                report = body["choices"][0]["message"]["content"]
            self.call_from_thread(self._apply_ai_report, report, model, None)
        except Exception as exc:
            self.call_from_thread(self._apply_ai_report, "", model, f"{exc} ({base_url})")
        finally:
            self.ai_running = False

    def _apply_ai_report(self, report: str, model: str, err: Optional[str]) -> None:
        md = self.query_one("#ai-markdown", Markdown)
        if err:
            md.update(
                f"### AI Endpoint Unreachable\n\n`{err}`\n\n"
                "Start Ollama locally (`ollama serve`) or set `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_API_KEY`."
            )
            self.notify("AI audit failed.", severity="error")
            return
        self.last_ai_report = report
        md.update(f"### AI Audit (`{model}`)\n\n{report}")
        self.notify("AI audit complete.")


if __name__ == "__main__":
    WifiDashboard().run()