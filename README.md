# UniFi Network Audit

[![Tests](https://github.com/MikeRiveira/unifi-network-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/MikeRiveira/unifi-network-audit/actions/workflows/tests.yml)
[![CodeQL](https://github.com/MikeRiveira/unifi-network-audit/actions/workflows/codeql.yml/badge.svg)](https://github.com/MikeRiveira/unifi-network-audit/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**A security and hygiene check for UniFi networks, one site or many:** old firmware, devices that dropped offline, Wi-Fi with weak security, port forwards that expose Remote Desktop or file sharing to the internet, UPnP, threat management that's switched off, and flat networks with no VLANs.

UniFi makes it easy to stand up a store network in an afternoon. Years later the guest Wi-Fi shares a network with the service drive, someone forwarded RDP "just for the weekend", and two access points are three firmware versions behind. This tool finds those in seconds, and it only reads.

> I built this for my work as IT Manager for a dealership group running UniFi across six stores. The sample data uses a fictional company, **Demo Auto Group**.

---

## Quick start

```bash
git clone https://github.com/MikeRiveira/unifi-network-audit
cd unifi-network-audit
pip install .

unifiaudit audit samples --as-of 2026-11-28
```

```text
2 site(s): 3 fail, 9 warn, 5 info

harbor-point  [WARN]
  WARN  Devices       HP-AP-Showroom: firmware 6.6.77 has an update (6.7.31)

seaview  [FAIL]
  FAIL  Devices       SV-AP-Lot: UAP-AC-M offline for 11 day(s)
  WARN  Devices       f4:e2:c6:00:01:04: not adopted: an unmanaged device is on the network
  WARN  Devices       SV-Gateway: firmware 4.1.13 has an update (4.3.9)
  FAIL  Wi-Fi         Seaview-Service-Tablets: uses WEP, WPA1 or TKIP, which can be cracked; switch to WPA2/WPA3 with AES
  WARN  Wi-Fi         Seaview: password is only 9 characters; use 12 or more
  WARN  Wi-Fi         Seaview Customers: guest network without client isolation: guests can reach each other
  WARN  Networks      segmentation: everything is on one flat network; put guests, cameras, POS and phones on separate VLANs
  FAIL  Port forwards Server RDP: exposes Remote Desktop to the internet (to 192.168.1.20:3389)
  INFO  Port forwards Camera NVR: port 8443 open to anyone (to 192.168.1.30:443); confirm it's still needed
  WARN  Settings      Device SSH: on with password login; turn it off or use SSH keys
  WARN  Settings      Threat management: IDS/IPS is off
  WARN  Settings      UPnP: on: any device inside can open ports to the internet by itself
  ...
```

## Three ways to use it

### 1. Every console at once, from UniFi Site Manager

If your consoles are linked to your UI account, one API key covers them all. This mode checks device status and firmware only (that's what the Site Manager API offers):

```bash
export UNIFI_API_KEY=...        # unifi.ui.com > API > Create API key
unifiaudit cloud
```

```text
41 device(s) on 6 console(s): 1 offline, 3 with firmware updates

  FAIL  Seaview UXG              SV-AP-Lot: UAP-AC-M offline
  WARN  Harbor Point UDM         HP-AP-Showroom: firmware 6.6.77 has an update (6.7.31)
```

### 2. Full audit of one site, from the local console

The full audit (Wi-Fi, port forwards, settings) needs the console's own data. Create a **local, view-only admin** on the console, then:

```bash
export UNIFI_USERNAME=audit UNIFI_PASSWORD=...
unifiaudit fetch 10.10.0.1 --out sites/harbor-point
unifiaudit audit sites
```

- `--site` picks a site other than `default`, and `--legacy` works with a self-hosted Network application instead of UniFi OS.
- Consoles use a self-signed certificate. Pass it with `--ca-file console.pem`, or use `--insecure` only on a network you trust.
- **Passwords and keys are masked before anything is saved:** Wi-Fi and RADIUS passwords, PPPoE and VPN keys, device SSH passwords and every other `x_` secret field. The audit only needs their length.

### 3. From saved JSON

`audit` reads a folder per site containing the Network application's API responses: `devices.json` (`stat/device`), `wlans.json` (`rest/wlanconf`), `networks.json` (`rest/networkconf`), `portforwards.json` (`rest/portforward`) and `settings.json` (`rest/setting`). Any file can be missing; its checks are skipped. See [`samples/`](samples/).

## What it checks

| Area | Fails when | Warns when | Notes (info) |
|---|---|---|---|
| **Devices** | offline for a week or more | offline for 2+ hours, firmware update waiting, device not adopted | |
| **Wi-Fi** | open network that isn't a guest network; WEP, WPA1 or TKIP | password under 12 characters; guest network without client isolation | WPA2 only, PMF off, open guest network |
| **Networks** | | everything on one flat network | |
| **Port forwards** | RDP, SMB, SSH, Telnet, VNC, SQL, WinRM, FTP open to anyone | the same, limited to one source address | any other port open to anyone |
| **Settings** | | UPnP on, IDS/IPS off, device SSH with password login | IDS (detect only), firmware auto-update off |

Use `--all` to see what passed, `--json results.json` for other tools, and `--fail-on warn` to make a scheduled job fail on warnings too.

## Security notes

- Every command only reads. Nothing is changed on the console.
- Credentials are read from environment variables, never from arguments (which end up in shell history) and never printed.
- Use a dedicated view-only local admin for `fetch`, and a Site Manager API key you can revoke.

## Tests

```bash
pip install -e ".[test]"
pytest
```

26 tests run against the sample sites and a fake console, so no network is needed. CI runs them on Python 3.11 to 3.13, plus CodeQL.

## Related projects

- [Endpoint Compliance Report](https://github.com/MikeRiveira/endpoint-compliance-report): patch, antivirus and encryption report from any RMM export
- [Domain Security Checker](https://github.com/MikeRiveira/domain-security-checker): daily SPF, DKIM and DMARC checks
- [Dealership IT Playbooks](https://github.com/MikeRiveira/dealership-it-playbooks): including a new-store network checklist

## License

[MIT](LICENSE). Not affiliated with Ubiquiti. UniFi is a trademark of Ubiquiti Inc.
