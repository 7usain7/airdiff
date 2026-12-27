from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import unicodedata
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from rich.markup import escape as escape_markup

OS_NAME = platform.system().lower()
DNS_CHECK_HOST = os.getenv("WIFI_DNS_CHECK_HOST", "example.com")

# Zero-width & invisible Unicode characters frequently abused in SSID spoofing
_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Compact built-in OUI vendor prefix table (AA:BB:CC -> Vendor)
# Covers major AP vendors, consumer routers, mobile devices, and common DIY/attacker boards.
BUILTIN_OUI_VENDORS: dict[str, str] = {
    # Ubiquiti
    "00:15:6d": "Ubiquiti",
    "00:27:22": "Ubiquiti",
    "04:18:d6": "Ubiquiti",
    "18:e8:29": "Ubiquiti",
    "24:5a:4c": "Ubiquiti",
    "24:a4:3c": "Ubiquiti",
    "44:d9:e7": "Ubiquiti",
    "68:72:51": "Ubiquiti",
    "70:a7:41": "Ubiquiti",
    "74:83:c2": "Ubiquiti",
    "78:45:58": "Ubiquiti",
    "78:8a:20": "Ubiquiti",
    "80:2a:a8": "Ubiquiti",
    "ac:8b:a9": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti",
    "d0:21:f9": "Ubiquiti",
    "dc:9f:db": "Ubiquiti",
    "e0:63:da": "Ubiquiti",
    "f0:9f:c2": "Ubiquiti",
    "fc:ec:da": "Ubiquiti",
    # Cisco / Meraki
    "00:18:0a": "Cisco Meraki",
    "0c:8d:db": "Cisco Meraki",
    "34:56:fe": "Cisco Meraki",
    "88:15:44": "Cisco Meraki",
    "e0:cb:bc": "Cisco Meraki",
    "00:1b:d5": "Cisco",
    "00:26:cb": "Cisco",
    "3c:ce:73": "Cisco",
    "58:bc:27": "Cisco",
    "f4:cf:e2": "Cisco",
    # Aruba / HPE
    "00:0b:86": "Aruba",
    "00:1a:1e": "Aruba",
    "00:24:6c": "Aruba",
    "24:de:c6": "Aruba",
    "6c:f3:7f": "Aruba",
    "9c:1c:12": "Aruba",
    "ac:a3:1e": "Aruba",
    "d8:c7:c8": "Aruba",
    # TP-Link
    "14:cc:20": "TP-Link",
    "1c:3b:f3": "TP-Link",
    "30:b5:c2": "TP-Link",
    "50:c7:bf": "TP-Link",
    "54:af:97": "TP-Link",
    "60:32:b1": "TP-Link",
    "6c:5a:b0": "TP-Link",
    "74:da:88": "TP-Link",
    "98:da:c4": "TP-Link",
    "a8:42:a1": "TP-Link",
    "b0:95:75": "TP-Link",
    "c0:06:c3": "TP-Link",
    "d8:07:b6": "TP-Link",
    "e4:fa:c4": "TP-Link",
    "f4:f2:6d": "TP-Link",
    # Netgear
    "00:14:6c": "Netgear",
    "00:1e:2a": "Netgear",
    "20:4e:7f": "Netgear",
    "28:c6:8e": "Netgear",
    "44:94:fc": "Netgear",
    "6c:b0:ce": "Netgear",
    "84:1b:5e": "Netgear",
    "a0:40:a0": "Netgear",
    "c4:04:15": "Netgear",
    "e0:46:9a": "Netgear",
    # Asus
    "04:92:26": "ASUS",
    "0c:9d:92": "ASUS",
    "10:7b:44": "ASUS",
    "1c:87:2c": "ASUS",
    "2c:fd:a1": "ASUS",
    "38:d5:47": "ASUS",
    "50:46:5d": "ASUS",
    "60:45:cb": "ASUS",
    "70:8b:cd": "ASUS",
    "ac:9e:17": "ASUS",
    "b0:6e:bf": "ASUS",
    "f0:2f:74": "ASUS",
    # Linksys / Belkin
    "00:14:bf": "Linksys",
    "00:1a:70": "Linksys",
    "14:91:82": "Linksys",
    "20:aa:4b": "Linksys",
    "58:6d:8f": "Linksys",
    "c0:56:27": "Linksys",
    # MikroTik
    "08:55:31": "MikroTik",
    "18:fd:74": "MikroTik",
    "2c:c8:1b": "MikroTik",
    "48:8f:5a": "MikroTik",
    "4c:5e:0c": "MikroTik",
    "64:d1:54": "MikroTik",
    "74:4d:28": "MikroTik",
    "b8:69:f4": "MikroTik",
    "cc:2d:e0": "MikroTik",
    "d4:ca:6d": "MikroTik",
    "dc:2c:6e": "MikroTik",
    "e4:8d:8c": "MikroTik",
    # Eero / Amazon / Google
    "74:ac:b9": "Eero",
    "90:5c:44": "Eero",
    "f4:03:2a": "Eero",
    "3c:5c:c4": "Amazon",
    "44:65:0d": "Amazon",
    "68:54:fd": "Amazon",
    "74:c2:46": "Amazon",
    "fc:a1:83": "Amazon",
    "3c:28:6d": "Google",
    "54:60:09": "Google",
    "94:eb:2c": "Google",
    "f4:f5:d8": "Google",
    "f4:f5:e8": "Google",
    # Apple
    "00:1c:b3": "Apple",
    "04:0c:ce": "Apple",
    "10:dd:b1": "Apple",
    "18:af:61": "Apple",
    "28:cf:da": "Apple",
    "3c:07:54": "Apple",
    "40:b3:95": "Apple",
    "54:26:96": "Apple",
    "60:03:08": "Apple",
    "70:56:81": "Apple",
    "88:66:a5": "Apple",
    "a4:83:e7": "Apple",
    "ac:bc:32": "Apple",
    "bc:52:b7": "Apple",
    "c8:2a:14": "Apple",
    "d0:03:4b": "Apple",
    "dc:a9:04": "Apple",
    "f0:18:98": "Apple",
    "f4:5c:89": "Apple",
    # Samsung
    "00:1a:8a": "Samsung",
    "10:1d:c0": "Samsung",
    "24:4b:81": "Samsung",
    "34:23:ba": "Samsung",
    "50:01:bb": "Samsung",
    "78:47:1d": "Samsung",
    "84:25:db": "Samsung",
    "a0:cc:2b": "Samsung",
    "c4:73:1e": "Samsung",
    "d0:22:be": "Samsung",
    # Intel
    "00:1b:21": "Intel",
    "3c:a9:f4": "Intel",
    "48:51:b7": "Intel",
    "60:57:18": "Intel",
    "80:86:f2": "Intel",
    "a4:4c:c8": "Intel",
    "d4:3b:04": "Intel",
    # DIY / Embedded / Common Rogue-AP Hardware
    "28:cd:c1": "Raspberry Pi",
    "2c:cf:67": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:c0:ca": "Alfa Network",
    "24:0a:c4": "Espressif",
    "30:ae:a4": "Espressif",
    "3c:71:bf": "Espressif",
    "5c:cf:7f": "Espressif",
    "84:cc:a8": "Espressif",
    "a4:cf:12": "Espressif",
    "bc:dd:c2": "Espressif",
    "c8:2b:96": "Espressif",
    "cc:50:e3": "Espressif",
    "dc:4f:22": "Espressif",
    "ec:fa:bc": "Espressif",
    # Huawei / ZTE / Nokia / Synology / Sonos
    "00:e0:fc": "Huawei",
    "28:6e:d4": "Huawei",
    "48:46:fb": "Huawei",
    "70:72:3c": "Huawei",
    "00:11:32": "Synology",
    "00:0e:58": "Sonos",
    "5c:aa:fd": "Sonos",
    "94:9f:3e": "Sonos",
}

_EXTERNAL_OUI_CACHE: Optional[dict[str, str]] = None


@dataclass
class NetworkContext:
    gateway_ip: Optional[str] = None
    gateway_mac: Optional[str] = None
    dns_servers: list[str] = field(default_factory=list)
    dns_check_host: str = DNS_CHECK_HOST
    dns_check_ips: list[str] = field(default_factory=list)
    dns_check_error: Optional[str] = None


def _run_quick_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str, str]:
    if not shutil.which(cmd[0]):
        return -1, "", f"Missing binary: {cmd[0]}"
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout, proc.stderr.strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        return -1, "", str(exc)


# ========================================
# Local OUI Vendor Lookup
# ========================================
def _load_external_oui() -> dict[str, str]:
    global _EXTERNAL_OUI_CACHE
    if _EXTERNAL_OUI_CACHE is not None:
        return _EXTERNAL_OUI_CACHE

    cache: dict[str, str] = {}
    candidates = [
        Path("output") / "oui.txt",
        Path(__file__).resolve().parent / "oui.txt",
        Path("/usr/share/misc/oui.txt"),
        Path("/usr/share/ieee-data/oui.txt"),
    ]
    for path in candidates:
        if not path.exists():
            continue
        try:
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^\s*([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})\s+\(hex\)\s+(.+)$", line)
                if m:
                    prefix = m.group(1).lower().replace("-", ":")
                    cache[prefix] = m.group(2).strip()[:32]
            if cache:
                break
        except OSError:
            continue

    _EXTERNAL_OUI_CACHE = cache
    return cache


def lookup_oui_vendor(mac: str) -> str:
    if not mac or mac.lower() in ("unknown", "<redacted>"):
        return "Unknown"
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) < 3:
        return "Unknown"
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return "Unknown"

    if first_octet & 0x02:
        return "Randomized"

    prefix = ":".join(f"{int(p, 16):02x}" for p in parts[:3])
    if prefix in BUILTIN_OUI_VENDORS:
        return BUILTIN_OUI_VENDORS[prefix]
    ext = _load_external_oui()
    return ext.get(prefix, "Unknown")


# ========================================
# Gateway & DNS Integrity Discovery
# ========================================
def get_default_gateway() -> Optional[str]:
    if OS_NAME == "darwin":
        code, out, _ = _run_quick_cmd(["route", "-n", "get", "default"])
        if code == 0:
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    elif OS_NAME == "linux":
        code, out, _ = _run_quick_cmd(["ip", "-4", "route", "show", "default"])
        if code == 0:
            m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    elif OS_NAME == "windows":
        code, out, _ = _run_quick_cmd(["route", "print", "0.0.0.0"])
        if code == 0:
            m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    return None


def get_dns_servers() -> list[str]:
    servers: list[str] = []
    if OS_NAME == "darwin":
        code, out, _ = _run_quick_cmd(["scutil", "--dns"])
        if code == 0:
            # Parse resolver #1 section first, falling back to all nameservers
            for m in re.finditer(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F.:]+)", out):
                ip = m.group(1).strip()
                if ip not in servers:
                    servers.append(ip)
    elif OS_NAME == "linux":
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            try:
                for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
                    m = re.match(r"^\s*nameserver\s+([0-9a-fA-F.:]+)", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
            except OSError:
                pass
    elif OS_NAME == "windows":
        code, out, _ = _run_quick_cmd(["ipconfig", "/all"])
        if code == 0:
            in_dns = False
            for line in out.splitlines():
                if "DNS Servers" in line:
                    in_dns = True
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
                elif in_dns:
                    if ":" in line:
                        in_dns = False
                    else:
                        m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                        if m and m.group(1) not in servers:
                            servers.append(m.group(1))
    return servers[:6]


def check_dns_resolution(host: str = DNS_CHECK_HOST) -> tuple[list[str], Optional[str]]:
    if not host:
        return [], None
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({str(info[4][0]) for info in infos})
        return ips, None
    except (socket.gaierror, OSError) as exc:
        return [], str(exc)


def collect_network_context(lan_devices: list[Any], dns_host: str = DNS_CHECK_HOST) -> NetworkContext:
    gw_ip = get_default_gateway()
    gw_mac: Optional[str] = None
    if gw_ip:
        for d in lan_devices:
            if getattr(d, "ip", None) == gw_ip:
                gw_mac = getattr(d, "mac", None)
                break
    dns_servers = get_dns_servers()
    dns_ips, dns_err = check_dns_resolution(dns_host)
    return NetworkContext(
        gateway_ip=gw_ip,
        gateway_mac=gw_mac,
        dns_servers=dns_servers,
        dns_check_host=dns_host,
        dns_check_ips=dns_ips,
        dns_check_error=dns_err,
    )


# ========================================
# Defensive Heuristics
# ========================================
def normalize_ssid_for_spoof_check(ssid: str) -> str:
    # Fold compatibility forms (fullwidth, homoglyph-adjacent forms), remove zero-width chars
    folded = unicodedata.normalize("NFKC", ssid)
    folded = _INVISIBLE_CHARS_RE.sub("", folded)
    return folded.strip().lower()


def parse_rssi_dbm(signal_raw: str) -> Optional[int]:
    if not signal_raw:
        return None
    m = re.search(r"(-\d+)\s*dBm", signal_raw, re.IGNORECASE)
    if m:
        return int(m.group(1))
    m = re.search(r"(-\d+)", signal_raw)
    if m:
        return int(m.group(1))
    return None


def detect_arp_and_gateway_anomalies(
    live_lan: list[Any],
    live_ctx: Optional[NetworkContext],
    baseline: Optional[dict],
) -> tuple[list[str], list[str]]:
    alerts: list[str] = []
    warnings: list[str] = []

    # 1. Single-scan ARP conflict checks (work even without a baseline!)
    ip_to_macs: dict[str, set[str]] = {}
    mac_to_ips: dict[str, set[str]] = {}
    for d in live_lan:
        ip = getattr(d, "ip", "")
        mac = getattr(d, "mac", "").lower()
        if not ip or not mac:
            continue
        ip_to_macs.setdefault(ip, set()).add(mac)
        mac_to_ips.setdefault(mac, set()).add(ip)

    for ip, macs in sorted(ip_to_macs.items()):
        if len(macs) > 1:
            alerts.append(
                f"ARP SPOOFING SUSPECTED: IP {ip} claimed by multiple MACs ({', '.join(sorted(macs))})"
            )

    gw_ip = live_ctx.gateway_ip if live_ctx else None
    for mac, ips in sorted(mac_to_ips.items()):
        if len(ips) >= 2 and gw_ip and gw_ip in ips:
            alerts.append(
                f"ARP SPOOFING SUSPECTED: MAC {mac} claims default gateway {gw_ip} plus {', '.join(sorted(ips - {gw_ip}))}"
            )
        elif len(ips) >= 3:
            warnings.append(
                f"Single MAC {mac} mapped to {len(ips)} IPs ({', '.join(sorted(ips)[:5])})"
            )

    # 2. Pinned Default Gateway check vs baseline
    if baseline and live_ctx:
        base_ctx = baseline.get("network_context") or {}
        base_gw_ip = base_ctx.get("gateway_ip")
        base_gw_mac = (base_ctx.get("gateway_mac") or "").lower() or None

        if base_gw_ip and live_ctx.gateway_ip and live_ctx.gateway_ip != base_gw_ip:
            alerts.append(
                f"DEFAULT GATEWAY CHANGED: {base_gw_ip} -> {live_ctx.gateway_ip} (possible rogue DHCP/router)"
            )
        if base_gw_mac and live_ctx.gateway_mac and live_ctx.gateway_mac.lower() != base_gw_mac:
            alerts.append(
                f"GATEWAY MAC CHANGED for {live_ctx.gateway_ip}: {base_gw_mac} -> {live_ctx.gateway_mac.lower()} "
                f"(possible ARP poisoning / MITM)"
            )

    return alerts, warnings


def detect_dns_anomalies(
    live_ctx: Optional[NetworkContext],
    baseline: Optional[dict],
    ping_healthy: bool,
) -> tuple[list[str], list[str]]:
    alerts: list[str] = []
    warnings: list[str] = []
    if not live_ctx:
        return alerts, warnings

    # Detect DNS resolving a public host to a private/loopback IP (captive portal / DNS hijack)
    private_hits: list[str] = []
    for ip_str in live_ctx.dns_check_ips:
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                private_hits.append(ip_str)
        except ValueError:
            continue

    if private_hits and live_ctx.dns_check_host:
        alerts.append(
            f"DNS HIJACK / CAPTIVE PORTAL: '{live_ctx.dns_check_host}' resolved to local IP(s) {', '.join(private_hits)}"
        )

    if live_ctx.dns_check_error and ping_healthy:
        warnings.append(
            f"DNS resolution failed for '{live_ctx.dns_check_host}' while ICMP ping is healthy ({live_ctx.dns_check_error})"
        )

    if baseline:
        base_ctx = baseline.get("network_context") or {}
        base_dns = set(base_ctx.get("dns_servers") or [])
        live_dns = set(live_ctx.dns_servers or [])
        if base_dns and live_dns and base_dns != live_dns:
            alerts.append(
                f"DNS SERVERS CHANGED: {', '.join(sorted(base_dns))} -> {', '.join(sorted(live_dns))}"
            )

    return alerts, warnings


def detect_ssid_lookalikes(
    base_ssids: set[str],
    live_nets: list[Any],
) -> tuple[list[str], list[str]]:
    alerts: list[str] = []
    warnings: list[str] = []
    if not base_ssids:
        return alerts, warnings

    valid_base = {s for s in base_ssids if s and s not in ("<redacted>", "<hidden>")}
    norm_to_base: dict[str, set[str]] = {}
    for bs in valid_base:
        norm_to_base.setdefault(normalize_ssid_for_spoof_check(bs), set()).add(bs)

    seen_flagged: set[tuple[str, str]] = set()
    for n in live_nets:
        ssid = getattr(n, "ssid", "")
        if not ssid or ssid in ("<redacted>", "<hidden>") or ssid in valid_base:
            continue
        norm = normalize_ssid_for_spoof_check(ssid)
        # Exact match after Unicode NFKC / zero-width / whitespace / case folding -> strong spoof indicator
        if norm in norm_to_base:
            targets = ", ".join(sorted(norm_to_base[norm]))
            key = ("spoof", ssid)
            if key not in seen_flagged:
                seen_flagged.add(key)
                alerts.append(
                    f"SSID SPOOF / HOMOGLYPH: '{ssid}' (BSSID {n.bssid}, Ch {n.channel}) "
                    f"mimics baseline SSID '{targets}'"
                )
            continue

        # Fuzzy similarity check (e.g., HomeWiFi vs HomeWiFi_Free or H0meWiFi)
        for bs in valid_base:
            if len(bs) < 4 or len(ssid) < 4:
                continue
            ratio = difflib.SequenceMatcher(None, norm, normalize_ssid_for_spoof_check(bs)).ratio()
            if ratio >= 0.80:
                key = ("lookalike", f"{ssid}->{bs}")
                if key not in seen_flagged:
                    seen_flagged.add(key)
                    warnings.append(
                        f"SSID lookalike: '{ssid}' (BSSID {n.bssid}) resembles baseline '{bs}' ({int(ratio * 100)}% similar)"
                    )
                break

    return alerts, warnings


def detect_connected_ap_drift(
    baseline: Optional[dict],
    live_nets: list[Any],
    security_rank_fn: Any,
) -> tuple[list[str], list[str]]:
    alerts: list[str] = []
    warnings: list[str] = []
    if not baseline:
        return alerts, warnings

    base_conn = baseline.get("connected_ap")
    if not isinstance(base_conn, dict):
        return alerts, warnings

    live_conn = next((n for n in live_nets if getattr(n, "connected", False)), None)
    if not live_conn:
        return alerts, warnings

    base_ssid = base_conn.get("ssid", "")
    base_bssid = (base_conn.get("bssid") or "unknown").lower()
    base_sec = base_conn.get("security", "Unknown")
    base_band = base_conn.get("band", "Unknown")

    if base_ssid and base_ssid not in ("<redacted>", "<hidden>") and live_conn.ssid != base_ssid:
        warnings.append(f"Connected SSID changed: '{base_ssid}' -> '{live_conn.ssid}'")
        return alerts, warnings

    if (
        base_bssid not in ("", "unknown", "<redacted>")
        and live_conn.bssid not in ("", "unknown", "<redacted>")
        and live_conn.bssid.lower() != base_bssid
    ):
        base_rank = security_rank_fn(base_sec)
        live_rank = security_rank_fn(live_conn.security)
        if base_rank >= 2 and 0 <= live_rank < base_rank:
            alerts.append(
                f"CONNECTED AP DRIFT + DOWNGRADE: roamed from {base_bssid} ({base_sec}) "
                f"to {live_conn.bssid} ({live_conn.security})"
            )
        else:
            warnings.append(
                f"Connected AP roamed BSSID on '{live_conn.ssid}': {base_bssid} -> {live_conn.bssid} "
                f"({base_band} -> {live_conn.band})"
            )

    return alerts, warnings


def detect_rssi_and_vendor_anomalies(
    ref_entries: list[dict],
    live_net: Any,
) -> tuple[list[str], list[str]]:
    alerts: list[str] = []
    warnings: list[str] = []

    # 1. RSSI spike check
    live_dbm = parse_rssi_dbm(getattr(live_net, "signal_raw", ""))
    ref_dbms = [
        d for d in (parse_rssi_dbm(str(r.get("signal_raw", ""))) for r in ref_entries)
        if d is not None
    ]
    if live_dbm is not None and ref_dbms:
        max_ref_dbm = max(ref_dbms)
        if live_dbm - max_ref_dbm >= 18:
            warnings.append(
                f"RSSI spike on '{live_net.ssid}' ({live_net.bssid}): {live_dbm} dBm vs baseline max {max_ref_dbm} dBm "
                f"(+{live_dbm - max_ref_dbm} dBm)"
            )
    elif live_net.signal_pct is not None:
        ref_pcts = [r.get("signal_pct") for r in ref_entries if isinstance(r.get("signal_pct"), int)]
        if ref_pcts and live_net.signal_pct - max(ref_pcts) >= 25:
            warnings.append(
                f"Signal spike on '{live_net.ssid}': {live_net.signal_pct}% vs baseline max {max(ref_pcts)}%"
            )

    # 2. OUI Vendor mismatch check for new BSSID on known SSID
    ref_bssids = {
        (r.get("bssid") or "").lower()
        for r in ref_entries
        if (r.get("bssid") or "").lower() not in ("", "unknown", "<redacted>")
    }
    live_bssid = (getattr(live_net, "bssid", "") or "").lower()
    if ref_bssids and live_bssid not in ("", "unknown", "<redacted>") and live_bssid not in ref_bssids:
        ref_vendors = {
            v for v in (lookup_oui_vendor(b) for b in ref_bssids)
            if v not in ("Unknown",)
        }
        live_vendor = lookup_oui_vendor(live_bssid)
        if ref_vendors and live_vendor != "Unknown" and live_vendor not in ref_vendors:
            alerts.append(
                f"VENDOR MISMATCH on '{live_net.ssid}': BSSID {live_bssid} is {live_vendor} "
                f"(baseline vendor: {', '.join(sorted(ref_vendors))})"
            )

    return alerts, warnings


# ========================================
# Passive Deauth / Instability Detector
# ========================================
class DeauthDetector:
    """Correlates ping-loss bursts and disconnect transitions with RF anomalies."""

    def __init__(self, window_size: int = 10) -> None:
        self.recent_pings: deque[bool] = deque(maxlen=window_size)
        self.was_connected: Optional[bool] = None
        self.last_disconnect_ts: float = 0.0
        self.last_loss_burst_ts: float = 0.0

    def record_ping(self, success: bool, now: Optional[float] = None) -> None:
        ts = now if now is not None else time.time()
        self.recent_pings.append(success)
        if len(self.recent_pings) >= 5:
            lost = self.recent_pings.count(False)
            if lost / len(self.recent_pings) >= 0.40:
                self.last_loss_burst_ts = ts

    def record_connection_state(self, connected: bool, now: Optional[float] = None) -> bool:
        ts = now if now is not None else time.time()
        dropped = (self.was_connected is True) and (not connected)
        if dropped:
            self.last_disconnect_ts = ts
        self.was_connected = connected
        return dropped

    def evaluate(
        self,
        rf_alerts_present: bool,
        rf_warnings_present: bool,
        now: Optional[float] = None,
    ) -> tuple[list[str], list[str]]:
        ts = now if now is not None else time.time()
        alerts: list[str] = []
        warnings: list[str] = []

        recent_disconnect = (ts - self.last_disconnect_ts) <= 60.0 and self.last_disconnect_ts > 0
        recent_loss_burst = (ts - self.last_loss_burst_ts) <= 30.0 and self.last_loss_burst_ts > 0

        if (recent_disconnect or recent_loss_burst) and rf_alerts_present:
            reasons = []
            if recent_disconnect:
                reasons.append("Wi-Fi disconnect")
            if recent_loss_burst:
                reasons.append("packet-loss burst")
            alerts.append(
                f"POSSIBLE DEAUTH / EVIL-TWIN ATTACK: {' + '.join(reasons)} coincided with RF security alert(s)"
            )
        elif recent_disconnect and rf_warnings_present:
            warnings.append("Recent Wi-Fi disconnect coincided with nearby RF/channel changes")
        elif recent_loss_burst:
            lost = self.recent_pings.count(False)
            total = len(self.recent_pings)
            warnings.append(
                f"Link instability burst: {lost}/{total} recent pings dropped (possible interference or deauth)"
            )

        return alerts, warnings


# ========================================
# Persistent Alert Logger & Notifications
# ========================================
class AlertLogger:
    """Deduplicates alerts with a cooldown and appends them to alerts.jsonl with rotation."""

    def __init__(
        self,
        log_path: Path,
        cooldown_seconds: float = 300.0,
        max_lines: int = 2000,
    ) -> None:
        self.log_path = log_path
        self.cooldown_seconds = cooldown_seconds
        self.max_lines = max_lines
        self._last_logged: dict[tuple[str, str], float] = {}
        self.timeline: list[dict[str, Any]] = []
        self._load_recent()

    def _load_recent(self) -> None:
        if not self.log_path.exists():
            return
        try:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()[-100:]
            for line in lines:
                if line.strip():
                    self.timeline.append(json.loads(line))
        except (OSError, json.JSONDecodeError):
            pass

    def _rotate_if_needed(self) -> None:
        try:
            if not self.log_path.exists():
                return
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
            if len(lines) > self.max_lines:
                trimmed = lines[-self.max_lines :]
                self.log_path.write_text("\n".join(trimmed) + "\n", encoding="utf-8")
        except OSError:
            pass

    def record(self, severity: str, message: str, now: Optional[float] = None) -> bool:
        """Logs the alert if outside cooldown. Returns True if newly emitted."""
        ts = now if now is not None else time.time()
        key = (severity, message)
        last = self._last_logged.get(key)
        if last is not None and (ts - last) < self.cooldown_seconds:
            return False

        self._last_logged[key] = ts
        entry = {
            "timestamp_utc": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "severity": severity,
            "message": message,
        }
        self.timeline.append(entry)
        if len(self.timeline) > 200:
            self.timeline = self.timeline[-200:]
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
            self._rotate_if_needed()
        except OSError:
            pass
        return True


def trigger_alert_notification(
    title: str,
    message: str,
    bell: bool = True,
    os_notify: bool = False,
) -> None:
    if bell:
        try:
            sys.stdout.write("\a")
            sys.stdout.flush()
        except OSError:
            pass
    if not os_notify:
        return

    safe_title = sanitize_text(title, max_len=64).replace('"', "'")
    safe_msg = sanitize_text(message, max_len=160).replace('"', "'")
    try:
        if OS_NAME == "darwin" and shutil.which("osascript"):
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{safe_msg}" with title "{safe_title}"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif OS_NAME == "linux" and shutil.which("notify-send"):
            subprocess.Popen(
                ["notify-send", safe_title, safe_msg],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except OSError:
        pass


# ========================================
# Hardening: Sanitization, URL & Integrity
# ========================================
def sanitize_text(value: str, max_len: int = 128) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _CTRL_CHARS_RE.sub(" ", cleaned)
    cleaned = _INVISIBLE_CHARS_RE.sub("", cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def sanitize_for_llm(obj: Any, max_len: int = 160) -> Any:
    if isinstance(obj, str):
        return sanitize_text(obj, max_len=max_len)
    if isinstance(obj, list):
        return [sanitize_for_llm(item, max_len=max_len) for item in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize_for_llm(v, max_len=max_len) for k, v in obj.items()}
    return obj


def is_insecure_remote_llm_url(base_url: str) -> bool:
    try:
        parsed = urlparse(base_url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() != "http":
        return False
    host = (parsed.hostname or "").lower()
    return host not in ("localhost", "127.0.0.1", "::1", "")


def compute_baseline_hash(baseline: dict) -> str:
    body = {k: v for k, v in baseline.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_baseline_integrity(baseline: dict) -> tuple[bool, Optional[str]]:
    expected = baseline.get("integrity_sha256")
    if not expected:
        return True, None  # Legacy baseline created before integrity hashing
    actual = compute_baseline_hash(baseline)
    if actual != expected:
        return False, "Baseline integrity check FAILED (baseline.json was modified externally or corrupted)."
    return True, None


def resolve_baseline_path(output_dir: Path, profile: str = "default") -> Path:
    """Returns baseline file path for a profile ('default' stays backwards-compatible)."""
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", (profile or "default").strip()).strip("._-")
    if not clean or clean.lower() == "default":
        return output_dir / "baseline.json"
    baselines_dir = output_dir / "baselines"
    baselines_dir.mkdir(parents=True, exist_ok=True)
    return baselines_dir / f"{clean}.json"


def trust_lan_device_in_baseline(baseline: dict, device_dict: dict) -> dict:
    """Adds or updates a single LAN device in the baseline and refreshes integrity hash."""
    updated = json.loads(json.dumps(baseline))
    mac = (device_dict.get("mac") or "").lower()
    devices = [d for d in updated.get("lan_devices", []) if (d.get("mac") or "").lower() != mac]
    devices.append(device_dict)
    updated["lan_devices"] = devices
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()
    updated["integrity_sha256"] = compute_baseline_hash(updated)
    return updated


def trust_network_in_baseline(baseline: dict, network_dict: dict) -> dict:
    """Adds or updates a single AP (SSID + BSSID) in the baseline and refreshes integrity hash."""
    updated = json.loads(json.dumps(baseline))
    ssid = network_dict.get("ssid", "")
    bssid = (network_dict.get("bssid") or "").lower()
    nets = [
        n
        for n in updated.get("networks", [])
        if not (n.get("ssid") == ssid and (n.get("bssid") or "").lower() == bssid)
    ]
    nets.append(network_dict)
    updated["networks"] = nets
    updated["updated_at"] = datetime.now(timezone.utc).isoformat()
    updated["integrity_sha256"] = compute_baseline_hash(updated)
    return updated


def render_alerts_log_text(timeline: list[dict[str, Any]], log_path: Path) -> str:
    safe_path = escape_markup(str(log_path))
    if not timeline:
        return (
            f"[dim]Log file: {safe_path}[/dim]\n\n"
            "[bold green]No alerts logged yet.[/bold green]\n"
            "High-priority alerts and warnings are automatically deduplicated and appended to this log."
        )
    lines = [f"[dim]Log file: {safe_path} ({len(timeline)} recent entries, newest first)[/dim]\n"]
    for item in reversed(timeline[-60:]):
        ts = escape_markup(str(item.get("timestamp_utc", ""))[:19].replace("T", " "))
        sev = str(item.get("severity", "INFO")).upper()
        msg = escape_markup(sanitize_text(str(item.get("message", "")), max_len=240))
        if sev == "ALERT":
            lines.append(f"[dim]{ts}[/dim] [bold red][ALERT][/bold red] {msg}")
        else:
            lines.append(f"[dim]{ts}[/dim] [yellow][WARN ][/yellow] {msg}")
    return "\n".join(lines)
