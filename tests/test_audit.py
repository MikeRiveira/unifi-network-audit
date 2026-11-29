import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from unifiaudit.audit import FAIL, INFO, PASS, WARN, SiteReport, _ports, audit_site, check_portforwards, check_wlans

NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
SAMPLES = Path(__file__).parent.parent / "samples"


def find(report, area, item):
    return [f for f in report.findings if f.area == area and f.item == item]


def write_site(tmp_path, **files):
    for key, data in files.items():
        (tmp_path / f"{key}.json").write_text(json.dumps({"data": data}))
    return tmp_path


def test_clean_site_only_has_one_firmware_warning():
    report = audit_site(SAMPLES / "harbor-point", NOW)
    problems = [f for f in report.findings if f.status != PASS]
    assert [(f.status, f.item) for f in problems] == [(WARN, "HP-AP-Showroom")]
    assert report.status == WARN
    assert report.loaded == ["devices", "wlans", "networks", "portforwards", "settings"]


def test_problem_site():
    report = audit_site(SAMPLES / "seaview", NOW)
    assert report.status == FAIL
    assert find(report, "Devices", "SV-AP-Lot")[0].detail == "UAP-AC-M offline for 11 day(s)"
    assert find(report, "Devices", "f4:e2:c6:00:01:04")[0].status == WARN
    assert find(report, "Wi-Fi", "Seaview-Service-Tablets")[0].status == FAIL
    assert find(report, "Port forwards", "Server RDP")[0].status == FAIL
    assert not find(report, "Port forwards", "Old DMS link")  # disabled rules are ignored
    assert {f.item for f in report.findings if f.area == "Settings"} == {"UPnP", "Threat management", "Device SSH", "Auto-update"}
    assert find(report, "Networks", "segmentation")[0].status == WARN


def test_findings_are_grouped_and_worst_first():
    report = audit_site(SAMPLES / "seaview", NOW)
    areas = [f.area for f in report.findings]
    assert areas == sorted(areas, key=["Devices", "Wi-Fi", "Networks", "Port forwards", "Settings"].index)
    wifi = [f.status for f in report.findings if f.area == "Wi-Fi"]
    assert wifi == sorted(wifi, key=[FAIL, WARN, INFO, PASS].index)


def test_recently_dropped_device_is_not_reported(tmp_path):
    site = write_site(tmp_path, devices=[{"name": "AP", "state": 0, "last_seen": NOW.timestamp() - 600}])
    report = audit_site(site, NOW)
    assert [f.status for f in report.findings] == [PASS]


def test_offline_for_hours_is_a_warning(tmp_path):
    site = write_site(tmp_path, devices=[{"name": "AP", "model": "U6-Lite", "state": 0, "last_seen": NOW.timestamp() - 5 * 3600}])
    (finding,) = audit_site(site, NOW).findings
    assert (finding.status, finding.detail) == (WARN, "U6-Lite offline")


@pytest.mark.parametrize("wlan, status", [
    ({"security": "open"}, FAIL),
    ({"security": "open", "is_guest": True, "l2_isolation": True}, INFO),
    ({"security": "wep"}, FAIL),
    ({"security": "wpapsk", "wpa_enc": "tkip", "x_passphrase": "x" * 20}, FAIL),
    ({"security": "wpapsk", "x_passphrase": "short", "wpa3_transition": True}, WARN),
    ({"security": "wpapsk", "x_passphrase": "x" * 20, "wpa3_transition": True}, PASS),
    ({"security": "wpapsk", "x_passphrase": "x" * 20}, INFO),
    ({"security": "wpaeap"}, PASS),
    ({"security": "wpapsk", "x_passphrase": "x" * 20, "is_guest": True, "l2_isolation": False}, WARN),
])
def test_wifi_rules(wlan, status):
    report = SiteReport("t")
    check_wlans(report, [{"name": "SSID", "enabled": True, **wlan}], [])
    assert max((f.status for f in report.findings), key=[PASS, INFO, WARN, FAIL].index) == status


def test_disabled_wlan_is_skipped_and_guest_network_by_purpose():
    report = SiteReport("t")
    check_wlans(report, [{"name": "Off", "enabled": False, "security": "open"},
                         {"name": "Cust", "security": "open", "networkconf_id": "g", "l2_isolation": True}],
                [{"_id": "g", "purpose": "guest"}])
    assert [(f.item, f.status) for f in report.findings] == [("Cust", INFO)]


def test_port_ranges_and_source_limits():
    assert "3389" in _ports("3000-4000") and "3000-4000" in _ports("3000-4000")
    assert _ports("80, 443") == ["80", "443"]
    report = SiteReport("t")
    check_portforwards(report, [
        {"name": "Range", "dst_port": "3000-4000", "fwd_port": "3000-4000", "fwd": "10.0.0.5"},
        {"name": "Vendor SSH", "src": "203.0.113.10", "dst_port": "22", "fwd": "10.0.0.6"},
        {"name": "Web", "src": "203.0.113.10", "dst_port": "443", "fwd": "10.0.0.7"},
    ])
    statuses = {f.item: (f.status, f.detail) for f in report.findings}
    assert statuses["Range"][0] == FAIL and "Remote Desktop" in statuses["Range"][1]
    assert statuses["Vendor SSH"] == (WARN, "exposes SSH to the internet (to 10.0.0.6:22), limited to 203.0.113.10")
    assert "Web" not in statuses


def test_plain_list_files_and_missing_site(tmp_path):
    (tmp_path / "settings.json").write_text(json.dumps([{"key": "usg", "upnp_enabled": True}]))
    report = audit_site(tmp_path, NOW)
    assert report.loaded == ["settings"] and report.findings[0].item == "UPnP"
    with pytest.raises(ValueError, match="none of"):
        audit_site(tmp_path / "empty-does-not-exist", NOW)
