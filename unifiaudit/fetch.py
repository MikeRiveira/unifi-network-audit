"""Download what the audit needs: from a local UniFi console, or device status from UniFi Site Manager.

Credentials come only from environment variables and are never printed or saved:
  local console:  UNIFI_USERNAME, UNIFI_PASSWORD  (use a local, view-only admin)
  Site Manager:   UNIFI_API_KEY                    (unifi.ui.com > API)
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from .audit import FILES

ENDPOINTS = {"devices": "stat/device", "wlans": "rest/wlanconf", "networks": "rest/networkconf",
             "portforwards": "rest/portforward", "settings": "rest/setting"}
SITE_MANAGER = "https://api.ui.com/v1"

# (method, url, headers, body) -> (status, headers, body bytes)
Transport = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


class FetchError(Exception):
    pass


def scrub_x_fields(value):
    """Mask every string field whose name starts with x_ (UniFi's prefix for secrets: Wi-Fi and
    RADIUS passwords, PPPoE and VPN keys, device SSH passwords, adoption keys). Only the length
    is kept, which is all the audit needs; on/off flags such as x_ssh_enabled are left alone."""
    if isinstance(value, dict):
        return {k: ("*" * len(v) if isinstance(k, str) and k.startswith("x_") and isinstance(v, str) else scrub_x_fields(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_x_fields(v) for v in value]
    return value


def ssl_context(ca_file: str | None = None, insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        # Opt-in only, for consoles still on their factory self-signed certificate.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=ca_file)


def urllib_transport(context: ssl.SSLContext) -> Transport:
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                         urllib.request.HTTPSHandler(context=context))

    def send(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        request = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with opener.open(request, timeout=30) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers or {}), e.read() or b""
    return send


def fetch_local(host: str, site: str, out: Path, transport: Transport, legacy: bool = False,
                env: dict | None = None) -> list[str]:
    """Log in to a UniFi console and save each API response into out/. Returns the files written."""
    env = os.environ if env is None else env
    username, password = env.get("UNIFI_USERNAME"), env.get("UNIFI_PASSWORD")
    if not username or not password:
        raise FetchError("set UNIFI_USERNAME and UNIFI_PASSWORD (a local, view-only admin is enough)")
    base = f"https://{host}"
    login = f"{base}/api/login" if legacy else f"{base}/api/auth/login"
    api = f"{base}/api/s/{urllib.parse.quote(site)}" if legacy else f"{base}/proxy/network/api/s/{urllib.parse.quote(site)}"

    body = json.dumps({"username": username, "password": password}).encode()
    status, headers, _ = transport("POST", login, {"Content-Type": "application/json"}, body)
    if status in (401, 403):
        raise FetchError("login refused: check the username and password")
    if status >= 400:
        raise FetchError(f"login failed with HTTP {status}" + ("" if legacy else " (older controllers need --legacy)"))
    request_headers = {"Accept": "application/json"}
    csrf = next((v for k, v in headers.items() if k.lower() == "x-csrf-token"), None)
    if csrf:
        request_headers["X-CSRF-Token"] = csrf

    out.mkdir(parents=True, exist_ok=True)
    written = []
    for key, endpoint in ENDPOINTS.items():
        status, _, data = transport("GET", f"{api}/{endpoint}", request_headers, None)
        if status >= 400:
            raise FetchError(f"{endpoint} returned HTTP {status} (is the site name '{site}' right?)")
        try:
            payload = json.loads(data)
        except ValueError as e:
            raise FetchError(f"{endpoint} didn't return JSON (is this a UniFi console?)") from e
        # Keep only lengths, so passwords and keys never land on disk.
        payload = scrub_x_fields(payload)
        path = out / FILES[key]
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        written.append(path.name)
    return written


def fetch_site_manager(transport: Transport, env: dict | None = None) -> list[dict]:
    """Every device on every console linked to the Site Manager account, flattened."""
    env = os.environ if env is None else env
    key = env.get("UNIFI_API_KEY")
    if not key:
        raise FetchError("set UNIFI_API_KEY (create one at unifi.ui.com under API)")
    devices, token = [], None
    while True:
        url = f"{SITE_MANAGER}/devices" + (f"?nextToken={urllib.parse.quote(token)}" if token else "")
        status, _, data = transport("GET", url, {"X-API-KEY": key, "Accept": "application/json"}, None)
        if status in (401, 403):
            raise FetchError("Site Manager refused the API key")
        if status >= 400:
            raise FetchError(f"Site Manager returned HTTP {status}")
        try:
            payload = json.loads(data)
        except ValueError as e:
            raise FetchError("Site Manager didn't return JSON") from e
        for host in payload.get("data", []):
            for device in host.get("devices", []):
                devices.append({**device, "hostName": host.get("hostName", "")})
        next_token = payload.get("nextToken")
        if not next_token or next_token == token:  # a repeated token would loop forever
            return devices
        token = next_token


def site_manager_findings(devices: list[dict]) -> list[tuple[str, str, str, str]]:
    """(console, device, status, detail) for offline devices and pending firmware, worst first."""
    rows = []
    for d in devices:
        name = d.get("name") or d.get("mac") or d.get("id", "device")
        if str(d.get("status", "")).lower() == "offline":
            rows.append((d["hostName"], name, "FAIL", f"{d.get('model', '')} offline".strip()))
        elif d.get("firmwareStatus") == "updateAvailable" or d.get("updateAvailable"):
            target = d.get("updateAvailable") if isinstance(d.get("updateAvailable"), str) else None
            rows.append((d["hostName"], name, "WARN",
                         f"firmware {d.get('version', '?')} has an update" + (f" ({target})" if target else "")))
    return sorted(rows, key=lambda r: (r[2] != "FAIL", r[0].lower(), r[1].lower()))
