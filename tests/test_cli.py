import json
from pathlib import Path

from unifiaudit.cli import main

SAMPLES = Path(__file__).parent.parent / "samples"


def test_audit_parent_folder(tmp_path, capsys):
    code = main(["audit", str(SAMPLES), "--as-of", "2026-11-28", "--json", str(tmp_path / "r.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert out.startswith("2 site(s): 3 fail, 9 warn, 5 info")
    assert "seaview  [FAIL]" in out and "Server RDP: exposes Remote Desktop" in out
    assert [s["site"] for s in json.loads((tmp_path / "r.json").read_text())] == ["harbor-point", "seaview"]


def test_audit_single_site_all_and_fail_on(capsys):
    assert main(["audit", str(SAMPLES / "harbor-point"), "--as-of", "2026-11-28"]) == 0
    assert main(["audit", str(SAMPLES / "harbor-point"), "--as-of", "2026-11-28", "--fail-on", "warn", "--all"]) == 1
    assert "PASS  Wi-Fi         DemoAuto-Staff: secure settings" in capsys.readouterr().out


def test_audit_missing(tmp_path, capsys):
    assert main(["audit", str(tmp_path / "nope")]) == 2
    assert "no site folders" in capsys.readouterr().err
