#!/usr/bin/env bash
set -euo pipefail

HELPER_DIR="$(cd "$(dirname "$0")" && pwd)/macos_helper"
APP_DIR="$HELPER_DIR/AirDiffScanner.app"
CONTENTS="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS/MacOS"

mkdir -p "$MACOS_DIR"

cat > "$CONTENTS/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>AirDiffScanner</string>
    <key>CFBundleIdentifier</key>
    <string>com.airdiff.scanner</string>
    <key>CFBundleName</key>
    <string>AirDiffScanner</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSLocationUsageDescription</key>
    <string>AirDiff needs Location Services permission to read nearby Wi-Fi SSIDs and BSSIDs for local diagnostics and rogue-AP detection.</string>
</dict>
</plist>
EOF

cat > "$HELPER_DIR/main.swift" << 'EOF'
import AppKit
import CoreLocation
import CoreWLAN
import Foundation

struct ScanNetwork: Codable {
    let ssid: String
    let bssid: String
    let channel: Int
    let band: String
    let rssi: Int
    let noise: Int
    let security: String
    let phy_mode: String
    let connected: Bool
}

struct ScanPayload: Codable {
    let authorized: Bool
    let error: String?
    let networks: [ScanNetwork]
}

func bandName(_ band: CWChannelBand) -> String {
    switch band {
    case .band2GHz: return "2.4 GHz"
    case .band5GHz: return "5 GHz"
    case .band6GHz: return "6 GHz"
    default: return "Unknown"
    }
}

func phyName(_ mode: CWPHYMode) -> String {
    switch mode {
    case .mode11a: return "802.11a"
    case .mode11b: return "802.11b"
    case .mode11g: return "802.11g"
    case .mode11n: return "802.11n"
    case .mode11ac: return "802.11ac"
    case .mode11ax: return "802.11ax"
    default: return mode.rawValue == 7 ? "802.11be" : "802.11"
    }
}

func bestNetworkPhy(_ net: CWNetwork) -> String {
    if let be = CWPHYMode(rawValue: 7), net.supportsPHYMode(be) { return "802.11be" }
    if net.supportsPHYMode(.mode11ax) { return "802.11ax" }
    if net.supportsPHYMode(.mode11ac) { return "802.11ac" }
    if net.supportsPHYMode(.mode11n) { return "802.11n" }
    if net.supportsPHYMode(.mode11a) { return "802.11a" }
    if net.supportsPHYMode(.mode11g) { return "802.11g" }
    if net.supportsPHYMode(.mode11b) { return "802.11b" }
    return "802.11"
}

// Check only base CWSecurity flags (transition/mixed flags match non-transition APs too)
func networkSecurity(_ net: CWNetwork) -> String {
    let wpa3P = net.supportsSecurity(.wpa3Personal)
    let wpa2P = net.supportsSecurity(.wpa2Personal)
    let wpa3E = net.supportsSecurity(.wpa3Enterprise)
    let wpa2E = net.supportsSecurity(.wpa2Enterprise)

    if wpa3P && wpa2P { return "WPA2/WPA3" }
    if wpa3P { return "WPA3 Personal" }
    if wpa2P { return "WPA2 Personal" }
    if wpa3E && wpa2E { return "WPA2/WPA3 Ent" }
    if wpa3E { return "WPA3 Enterprise" }
    if wpa2E { return "WPA2 Enterprise" }
    if net.supportsSecurity(.wpaPersonal) { return "WPA Personal" }
    if net.supportsSecurity(.wpaEnterprise) { return "WPA Enterprise" }
    if net.supportsSecurity(.WEP) || net.supportsSecurity(.dynamicWEP) { return "WEP" }
    if net.supportsSecurity(.none) { return "Open" }
    return "Unknown"
}

func interfaceSecurity(_ sec: CWSecurity) -> String {
    switch sec {
    case .wpa3Personal: return "WPA3 Personal"
    case .wpa3Transition: return "WPA2/WPA3"
    case .wpa3Enterprise: return "WPA3 Enterprise"
    case .wpa2Personal: return "WPA2 Personal"
    case .wpa2Enterprise: return "WPA2 Enterprise"
    case .wpaPersonalMixed: return "WPA/WPA2"
    case .wpaPersonal: return "WPA Personal"
    case .wpaEnterprise: return "WPA Enterprise"
    case .WEP, .dynamicWEP: return "WEP"
    case .none: return "Open"
    default: return "Unknown"
    }
}

class AuthHelper: NSObject, CLLocationManagerDelegate {
    let manager = CLLocationManager()

    func start() {
        manager.delegate = self
        if manager.authorizationStatus == .authorizedAlways {
            exit(0)
        }
        manager.requestWhenInUseAuthorization()
        manager.startUpdatingLocation()
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            exit(1)
        }
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        switch manager.authorizationStatus {
        case .authorizedAlways:
            manager.stopUpdatingLocation()
            exit(0)
        case .denied, .restricted:
            manager.stopUpdatingLocation()
            exit(2)
        default:
            break
        }
    }
}

func runScan(outPath: String?) {
    let manager = CLLocationManager()
    let authorized = (manager.authorizationStatus == .authorizedAlways)

    guard let iface = CWWiFiClient.shared().interface() else {
        writePayload(ScanPayload(authorized: authorized, error: "No Wi-Fi interface found", networks: []), to: outPath)
        return
    }

    let activeBSSID = iface.bssid()?.lowercased()
    let activeSSID = iface.ssid()

    do {
        let found = try iface.scanForNetworks(withSSID: nil)
        var results: [ScanNetwork] = []
        var matchedActive = false

        for net in found {
            let bssid = net.bssid?.lowercased() ?? "unknown"
            let ssid = net.ssid ?? (authorized ? "<hidden>" : "<redacted>")
            let isConn = (activeBSSID != nil && bssid == activeBSSID)
                || (activeBSSID == nil && activeSSID != nil && ssid == activeSSID)
            if isConn { matchedActive = true }

            let ch = net.wlanChannel?.channelNumber ?? 0
            let band = net.wlanChannel.map { bandName($0.channelBand) } ?? "Unknown"
            let phy = isConn ? phyName(iface.activePHYMode()) : bestNetworkPhy(net)

            results.append(ScanNetwork(
                ssid: ssid,
                bssid: bssid,
                channel: ch,
                band: band,
                rssi: net.rssiValue,
                noise: net.noiseMeasurement,
                security: networkSecurity(net),
                phy_mode: phy,
                connected: isConn
            ))
        }

        if !matchedActive, let ch = iface.wlanChannel() {
            results.insert(ScanNetwork(
                ssid: activeSSID ?? (authorized ? "<hidden>" : "<redacted>"),
                bssid: activeBSSID ?? "unknown",
                channel: ch.channelNumber,
                band: bandName(ch.channelBand),
                rssi: iface.rssiValue(),
                noise: iface.noiseMeasurement(),
                security: interfaceSecurity(iface.security()),
                phy_mode: phyName(iface.activePHYMode()),
                connected: true
            ), at: 0)
        }

        writePayload(ScanPayload(authorized: authorized, error: nil, networks: results), to: outPath)
    } catch {
        writePayload(ScanPayload(authorized: authorized, error: error.localizedDescription, networks: []), to: outPath)
    }
}

func writePayload(_ payload: ScanPayload, to outPath: String?) {
    let encoder = JSONEncoder()
    guard let data = try? encoder.encode(payload) else { exit(1) }
    if let path = outPath {
        try? data.write(to: URL(fileURLWithPath: path), options: .atomic)
    } else if let text = String(data: data, encoding: .utf8) {
        print(text)
    }
}

let args = CommandLine.arguments
if args.contains("--authorize") {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let helper = AuthHelper()
    helper.start()
    app.run()
} else {
    var outPath: String? = nil
    if let idx = args.firstIndex(of: "--out"), idx + 1 < args.count {
        outPath = args[idx + 1]
    }
    runScan(outPath: outPath)
}
EOF

echo "[+] Compiling AirDiffScanner.app..."
swiftc -O \
  -framework CoreWLAN \
  -framework CoreLocation \
  -framework AppKit \
  "$HELPER_DIR/main.swift" \
  -o "$MACOS_DIR/AirDiffScanner"

echo "[+] Signing bundle locally..."
codesign --force --deep --sign - "$APP_DIR"

echo "[+] Requesting Location Services permission (click Allow on the macOS prompt)..."
open -W "$APP_DIR" --args --authorize || true
echo "[+] Done! If no prompt appeared, enable AirDiffScanner in:"
echo "    System Settings -> Privacy & Security -> Location Services"