import json

import pytest

from unifiaudit.fetch import FetchError, fetch_local, fetch_site_manager, site_manager_findings

ENV = {"UNIFI_USERNAME": "audit", "UNIFI_PASSWORD": "pw-not-real"}


class FakeConsole:
    def __init__(self, login_status=200):
        self.calls = []
        self.login_status = login_status

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        if url.endswith("/login"):
            return self.login_status, {"X-CSRF-Token": "csrf-1"}, b"{}"
        data = [{"name": "Staff", "x_passphrase": "supersecret123"}] if url.endswith("wlanconf") else [{"name": url.rsplit("/", 1)[-1]}]
        return 200, {}, json.dumps({"meta": {"rc": "ok"}, "data": data}).encode()


def test_fetch_local_unifi_os(tmp_path):
    console = FakeConsole()
    written = fetch_local("10.0.0.1", "default", tmp_path, console, env=ENV)
    assert written == ["devices.json", "wlans.json", "networks.json", "portforwards.json", "settings.json"]
    assert console.calls[0][1] == "https://10.0.0.1/api/auth/login"
    assert console.calls[1][1] == "https://10.0.0.1/proxy/network/api/s/default/stat/device"
    assert console.calls[1][2]["X-CSRF-Token"] == "csrf-1"
    saved = (tmp_path / "wlans.json").read_text()
    assert "supersecret123" not in saved and '"**************"' in saved  # masked, length kept


def test_fetch_local_legacy_paths(tmp_path):
    console = FakeConsole()
    fetch_local("ctl.example:8443", "store1", tmp_path, console, legacy=True, env=ENV)
    assert console.calls[0][1] == "https://ctl.example:8443/api/login"
    assert console.calls[1][1] == "https://ctl.example:8443/api/s/store1/stat/device"


def test_fetch_local_errors(tmp_path):
    with pytest.raises(FetchError, match="UNIFI_USERNAME"):
        fetch_local("h", "default", tmp_path, FakeConsole(), env={})
    with pytest.raises(FetchError, match="login refused"):
        fetch_local("h", "default", tmp_path, FakeConsole(401), env=ENV)
    with pytest.raises(FetchError, match="--legacy"):
        fetch_local("h", "default", tmp_path, FakeConsole(404), env=ENV)


def test_password_never_in_error_messages(tmp_path):
    with pytest.raises(FetchError) as e:
        fetch_local("h", "default", tmp_path, FakeConsole(500), env=ENV)
    assert "pw-not-real" not in str(e.value)


def test_site_manager_paging_and_findings():
    pages = [
        {"data": [{"hostName": "Harbor Point UDM", "devices": [
            {"name": "HP-AP-1", "model": "U6-Pro", "status": "online", "firmwareStatus": "updateAvailable", "version": "6.6.77", "updateAvailable": "6.7.31"},
            {"name": "HP-AP-2", "status": "online", "firmwareStatus": "upToDate"}]}], "nextToken": "p2"},
        {"data": [{"hostName": "Seaview UXG", "devices": [{"name": "SV-AP-Lot", "model": "UAP-AC-M", "status": "offline"}]}]},
    ]
    seen = []

    def transport(method, url, headers, body):
        seen.append((url, headers["X-API-KEY"]))
        return 200, {}, json.dumps(pages[len(seen) - 1]).encode()

    devices = fetch_site_manager(transport, env={"UNIFI_API_KEY": "k"})
    assert [u for u, _ in seen] == ["https://api.ui.com/v1/devices", "https://api.ui.com/v1/devices?nextToken=p2"]
    assert len(devices) == 3
    assert site_manager_findings(devices) == [
        ("Seaview UXG", "SV-AP-Lot", "FAIL", "UAP-AC-M offline"),
        ("Harbor Point UDM", "HP-AP-1", "WARN", "firmware 6.6.77 has an update (6.7.31)"),
    ]


def test_site_manager_needs_key():
    with pytest.raises(FetchError, match="UNIFI_API_KEY"):
        fetch_site_manager(lambda *a: (200, {}, b"{}"), env={})
    with pytest.raises(FetchError, match="refused"):
        fetch_site_manager(lambda *a: (401, {}, b"{}"), env={"UNIFI_API_KEY": "bad"})
