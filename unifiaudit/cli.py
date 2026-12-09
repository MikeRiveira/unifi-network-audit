"""unifiaudit: security and hygiene checks for UniFi networks."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .audit import FAIL, INFO, SEVERITY, WARN, audit_site
from .fetch import FetchError, fetch_local, fetch_site_manager, site_manager_findings, ssl_context, urllib_transport


def print_reports(reports, show_all: bool) -> None:
    for report in reports:
        shown = report.findings if show_all else [f for f in report.findings if f.status != "PASS"]
        print(f"{report.site}  [{report.status}]")
        for f in shown:
            print(f"  {f.status:<4}  {f.area:<13} {f.item}: {f.detail}")
        if not shown:
            print("  no problems found")
        print()


def cmd_audit(args) -> int:
    folders = [p for p in args.sites if p.is_dir()]
    sites = []
    for folder in folders:
        # A folder can be one site, or a parent holding one folder per site.
        children = [c for c in sorted(folder.iterdir()) if c.is_dir()]
        sites += children if children and not any((folder / n).exists() for n in ("devices.json", "wlans.json")) else [folder]
    if not sites:
        print("error: no site folders found", file=sys.stderr)
        return 2
    try:
        now = datetime.fromisoformat(args.as_of).replace(hour=12, tzinfo=timezone.utc) if args.as_of else None
        reports = [audit_site(s, now=now, offline_hours=args.offline_hours) for s in sites]
    except (ValueError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    total = {level: sum(f.status == level for r in reports for f in r.findings) for level in (FAIL, WARN, INFO)}
    print(f"{len(reports)} site(s): {total[FAIL]} fail, {total[WARN]} warn, {total[INFO]} info\n")
    print_reports(reports, args.all)
    if args.json:
        args.json.write_text(json.dumps([{"site": r.site, "status": r.status, "findings": [vars(f) for f in r.findings]}
                                         for r in reports], indent=2), encoding="utf-8")
    threshold = {"fail": FAIL, "warn": WARN, "never": None}[args.fail_on]
    return 1 if threshold and any(SEVERITY[r.status] >= SEVERITY[threshold] for r in reports) else 0


def cmd_fetch(args) -> int:
    if args.insecure:
        print("warning: certificate checks are off for this connection", file=sys.stderr)
    transport = urllib_transport(ssl_context(args.ca_file, args.insecure))
    out = args.out or Path(args.site if args.site != "default" else args.host.split(":")[0])
    try:
        written = fetch_local(args.host, args.site, out, transport, legacy=args.legacy)
    except (FetchError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"saved {', '.join(written)} to {out}/ (passwords and keys masked)")
    return 0


def cmd_cloud(args) -> int:
    try:
        devices = fetch_site_manager(urllib_transport(ssl_context()))
    except (FetchError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    rows = site_manager_findings(devices)
    consoles = len({d["hostName"] for d in devices})
    print(f"{len(devices)} device(s) on {consoles} console(s): "
          f"{sum(r[2] == FAIL for r in rows)} offline, {sum(r[2] == WARN for r in rows)} with firmware updates\n")
    for console, name, status, detail in rows:
        print(f"  {status:<4}  {console:<24} {name}: {detail}")
    return 1 if any(r[2] == FAIL for r in rows) else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="unifiaudit", description=__doc__)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="check saved site data")
    a.add_argument("sites", nargs="+", type=Path, help="site folder(s), or a folder of site folders")
    a.add_argument("--offline-hours", type=int, default=2, help="report devices offline this long (2)")
    a.add_argument("--all", action="store_true", help="also show checks that passed")
    a.add_argument("--json", type=Path, help="write results as JSON")
    a.add_argument("--fail-on", choices=["fail", "warn", "never"], default="fail",
                   help="exit code 1 when any site reaches this level (default: fail)")
    a.add_argument("--as-of", metavar="YYYY-MM-DD", help="judge offline times as of this date (default: now)")
    a.set_defaults(func=cmd_audit)

    f = sub.add_parser("fetch", help="save one site's data from a local UniFi console")
    f.add_argument("host", help="console address, e.g. 192.168.1.1 or unifi.store.example")
    f.add_argument("--site", default="default", help="site name in the URL (default: default)")
    f.add_argument("--out", type=Path, help="folder to save into (default: the site or host name)")
    f.add_argument("--legacy", action="store_true", help="self-hosted Network application (not UniFi OS)")
    f.add_argument("--ca-file", help="trust this certificate (for a console's self-signed certificate)")
    f.add_argument("--insecure", action="store_true", help="skip certificate checks (only on a network you trust)")
    f.set_defaults(func=cmd_fetch)

    c = sub.add_parser("cloud", help="offline devices and firmware updates across every console in Site Manager")
    c.set_defaults(func=cmd_cloud)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
