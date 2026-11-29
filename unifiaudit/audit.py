"""Security and hygiene checks for one UniFi site, from the Network application's own JSON.

Each site is a folder holding the API responses saved by `unifiaudit fetch` (or by hand):
devices.json (stat/device), wlans.json (rest/wlanconf), networks.json (rest/networkconf),
portforwards.json (rest/portforward) and settings.json (rest/setting). Missing files are skipped.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

PASS, INFO, WARN, FAIL = "PASS", "INFO", "WARN", "FAIL"
SEVERITY = {PASS: 0, INFO: 1, WARN: 2, FAIL: 3}

# Services that should never be reachable straight from the internet.
RISKY_PORTS = {
    "21": "FTP", "22": "SSH", "23": "Telnet", "135": "RPC", "139": "NetBIOS", "445": "SMB (file sharing)",
    "1433": "SQL Server", "3306": "MySQL", "3389": "Remote Desktop", "5900": "VNC", "5985": "WinRM",
    "5986": "WinRM", "8291": "router admin",
}

FILES = {"devices": "devices.json", "wlans": "wlans.json", "networks": "networks.json",
         "portforwards": "portforwards.json", "settings": "settings.json"}


@dataclass
class Finding:
    area: str
    status: str
    item: str
    detail: str


@dataclass
class SiteReport:
    site: str
    findings: list[Finding] = field(default_factory=list)
    loaded: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        return max((f.status for f in self.findings), key=SEVERITY.get, default=PASS)

    def add(self, area: str, status: str, item: str, detail: str) -> None:
        self.findings.append(Finding(area, status, item, detail))


def read(path: Path) -> list[dict] | None:
    """API responses look like {"meta": {...}, "data": [...]}; plain lists are accepted too."""
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("data", [])
    return [row for row in data if isinstance(row, dict)]


def _ports(value) -> list[str]:
    """'3389', '80,443', '5000-5010' -> individual port strings (ranges are checked for risky ports inside them)."""
    out = []
    for part in str(value or "").replace(" ", "").split(","):
        if "-" in part:
            low, _, high = part.partition("-")
            if low.isdigit() and high.isdigit():
                out += [p for p in RISKY_PORTS if int(low) <= int(p) <= int(high)]
                out.append(part)
        elif part:
            out.append(part)
    return out


def check_devices(report: SiteReport, devices: list[dict], now: datetime, offline_hours: int) -> None:
    for d in devices:
        name = d.get("name") or d.get("mac") or "unnamed device"
        model = d.get("model", "")
        if d.get("adopted") is False:
            report.add("Devices", WARN, name, "not adopted: an unmanaged device is on the network")
            continue
        if d.get("state") not in (1, None):
            last = d.get("last_seen")
            hours = int((now.timestamp() - last) / 3600) if isinstance(last, (int, float)) else None
            if hours is None or hours >= offline_hours:
                since = f" for {hours // 24} day(s)" if hours and hours >= 24 else ""
                report.add("Devices", FAIL if (hours or 0) >= 24 * 7 else WARN, name, f"{model} offline{since}".strip())
                continue
        if d.get("upgradable"):
            target = d.get("upgrade_to_firmware")
            report.add("Devices", WARN, name,
                       f"firmware {d.get('version', '?')} has an update" + (f" ({target})" if target else ""))
    if devices and not any(f.area == "Devices" for f in report.findings):
        report.add("Devices", PASS, f"{len(devices)} device(s)", "all online and on current firmware")


def check_wlans(report: SiteReport, wlans: list[dict], networks: list[dict]) -> None:
    guest_nets = {n.get("_id") for n in networks if n.get("purpose") == "guest"}
    for w in wlans:
        if w.get("enabled") is False:
            continue
        name = w.get("name", "unnamed SSID")
        security = w.get("security", "")
        guest = bool(w.get("is_guest")) or w.get("networkconf_id") in guest_nets
        problems = 0
        if security == "open":
            if guest:
                report.add("Wi-Fi", INFO, name, "open guest network: fine with a portal, but traffic is unencrypted")
            else:
                report.add("Wi-Fi", FAIL, name, "open network with no password on a non-guest network")
            problems += 1
        elif security in ("wep",) or w.get("wpa_mode") == "wpa1" or w.get("wpa_enc") == "tkip":
            report.add("Wi-Fi", FAIL, name, "uses WEP, WPA1 or TKIP, which can be cracked; switch to WPA2/WPA3 with AES")
            problems += 1
        elif security == "wpapsk":
            passphrase = w.get("x_passphrase")
            if isinstance(passphrase, str) and len(passphrase) < 12:
                report.add("Wi-Fi", WARN, name, f"password is only {len(passphrase)} characters; use 12 or more")
                problems += 1
            if not guest and not (w.get("wpa3_support") or w.get("wpa3_transition")):
                report.add("Wi-Fi", INFO, name, "WPA2 only; turn on WPA2/WPA3 transition mode when your devices allow it")
                problems += 1
        if guest and w.get("l2_isolation") is False:
            report.add("Wi-Fi", WARN, name, "guest network without client isolation: guests can reach each other")
            problems += 1
        if w.get("pmf_mode") == "disabled" and security not in ("open", ""):
            report.add("Wi-Fi", INFO, name, "protected management frames (PMF) are off")
            problems += 1
        if not problems:
            report.add("Wi-Fi", PASS, name, "secure settings")


def check_networks(report: SiteReport, networks: list[dict]) -> None:
    lans = [n for n in networks if n.get("purpose") in ("corporate", "guest", "vlan-only")]
    if not lans:
        return
    if not any(n.get("purpose") == "guest" or n.get("vlan_enabled") for n in lans):
        report.add("Networks", WARN, "segmentation",
                   "everything is on one flat network; put guests, cameras, POS and phones on separate VLANs")
    else:
        report.add("Networks", PASS, "segmentation", f"{len(lans)} network(s), with VLANs or a guest network")


def check_portforwards(report: SiteReport, forwards: list[dict]) -> None:
    active = [f for f in forwards if f.get("enabled", True)]
    for f in active:
        name = f.get("name") or f"port {f.get('dst_port')}"
        ports = _ports(f.get("dst_port")) + _ports(f.get("fwd_port"))
        risky = sorted({RISKY_PORTS[p] for p in ports if p in RISKY_PORTS})
        open_to_all = f.get("src", "any") in ("any", "", None)
        target = f"{f.get('fwd', '?')}:{f.get('fwd_port', f.get('dst_port', '?'))}"
        if risky:
            report.add("Port forwards", FAIL if open_to_all else WARN, name,
                       f"exposes {', '.join(risky)} to the internet (to {target})"
                       + ("" if open_to_all else f", limited to {f.get('src')}"))
        elif open_to_all:
            report.add("Port forwards", INFO, name, f"port {f.get('dst_port')} open to anyone (to {target}); confirm it's still needed")
    if not active:
        report.add("Port forwards", PASS, "none", "no port forwards")


def check_settings(report: SiteReport, settings: list[dict]) -> None:
    by_key = {s.get("key"): s for s in settings}
    usg, ips, mgmt = by_key.get("usg", {}), by_key.get("ips", {}), by_key.get("mgmt", {})
    if usg.get("upnp_enabled"):
        report.add("Settings", WARN, "UPnP", "on: any device inside can open ports to the internet by itself")
    if ips:
        if ips.get("ips_mode", "disabled") == "disabled":
            report.add("Settings", WARN, "Threat management", "IDS/IPS is off")
        elif ips.get("ips_mode") == "ids":
            report.add("Settings", INFO, "Threat management", "detect only (IDS); IPS mode also blocks")
    if mgmt.get("x_ssh_enabled") and mgmt.get("x_ssh_auth_password_enabled", True):
        report.add("Settings", WARN, "Device SSH", "on with password login; turn it off or use SSH keys")
    if mgmt and mgmt.get("auto_upgrade") is False:
        report.add("Settings", INFO, "Auto-update", "firmware auto-update is off; schedule updates instead")
    if settings and not any(f.area == "Settings" for f in report.findings):
        report.add("Settings", PASS, "controller", "UPnP off, threat management on, SSH locked down")


def audit_site(folder: Path, now: datetime | None = None, offline_hours: int = 2) -> SiteReport:
    now = now or datetime.now(timezone.utc)
    report = SiteReport(folder.name)
    data = {key: read(folder / name) for key, name in FILES.items()}
    report.loaded = [key for key, value in data.items() if value is not None]
    if not report.loaded:
        raise ValueError(f"{folder}: none of {', '.join(FILES.values())} found")
    if data["devices"] is not None:
        check_devices(report, data["devices"], now, offline_hours)
    if data["wlans"] is not None:
        check_wlans(report, data["wlans"], data["networks"] or [])
    if data["networks"] is not None:
        check_networks(report, data["networks"])
    if data["portforwards"] is not None:
        check_portforwards(report, data["portforwards"])
    if data["settings"] is not None:
        check_settings(report, data["settings"])
    order = ["Devices", "Wi-Fi", "Networks", "Port forwards", "Settings"]
    report.findings.sort(key=lambda f: (order.index(f.area), -SEVERITY[f.status], f.item.lower()))
    return report
