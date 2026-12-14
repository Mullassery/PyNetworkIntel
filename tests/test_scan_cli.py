"""``pynetworkintel scan`` end to end through the real Scanner (nmap stubbed).

The command built ``Scanner(nuclei_path=..., nuclei_severity=...)``, which
Scanner does not accept, so every scan crashed before scanning. These tests
use the real Scanner class so a signature mismatch fails here.
"""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

from pynetworkintel import cli
from pynetworkintel.discovery.scanner import DeviceScanner
from pynetworkintel.models import Device


def _stub_nmap(monkeypatch):
    def discover(self, target):
        device = Device(ip="127.0.0.1", hostname="localhost")
        device.add_service(port=8080, name="http", version="1.0")
        return [device]

    monkeypatch.setattr(DeviceScanner, "discover", discover)


def _scan(monkeypatch, capsys, *extra):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pynetworkintel", "scan", "127.0.0.1", "--i-am-authorized", "--no-config-grab", *extra],
    )
    code = cli.main()
    return code, capsys.readouterr()


def test_scan_runs_with_the_real_scanner(monkeypatch, capsys):
    _stub_nmap(monkeypatch)
    code, out = _scan(monkeypatch, capsys, "--output", "json")
    assert code == 0
    assert json.loads(out.out)["devices"][0]["ip"] == "127.0.0.1"


def test_scan_with_nuclei_adds_verified_findings(monkeypatch, capsys, tmp_path):
    _stub_nmap(monkeypatch)
    nuclei = tmp_path / "nuclei"
    finding = {
        "template-id": "exposed-panel",
        "info": {"name": "Exposed admin panel", "severity": "high"},
        "host": "http://127.0.0.1:8080",
        "matched-at": "http://127.0.0.1:8080/admin",
    }
    nuclei.write_text(f"#!/bin/sh\necho '{json.dumps(finding)}'\n")
    nuclei.chmod(nuclei.stat().st_mode | stat.S_IEXEC)
    code, out = _scan(monkeypatch, capsys, "--nuclei", str(nuclei), "--output", "json")
    assert code == 0
    titles = [f["title"] for f in json.loads(out.out)["findings"]]
    assert any("Exposed admin panel" in t for t in titles), titles


def test_missing_nuclei_exits_2_before_scanning(monkeypatch, capsys, tmp_path):
    called = []
    monkeypatch.setattr(DeviceScanner, "discover", lambda self, t: called.append(t) or [])
    code, out = _scan(monkeypatch, capsys, "--nuclei", str(Path(tmp_path) / "no-nuclei"))
    assert code == 2 and not called
    assert "was not found" in out.err + out.out


def test_scan_without_nmap_exits_2_not_clean(monkeypatch, capsys):
    from pynetworkintel.discovery.scanner import NmapScanner

    monkeypatch.setattr(NmapScanner, "_check_nmap_available", lambda self: None)
    monkeypatch.setattr(
        "subprocess.run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("nmap"))
    )
    code, out = _scan(monkeypatch, capsys, "--output", "paif")
    assert code == 2 and out.out == ""
    assert "nmap was not found" in out.err + out.out


def test_status_messages_are_not_wrapped_or_parsed_as_markup(capsys):
    """A long path in an error stays on one line and keeps its brackets."""
    from pynetworkintel.progress import ProgressIndicator

    path = "/tmp/" + "deep/" * 40 + "[tools]/nuclei"
    ProgressIndicator().error(f"--nuclei: {path!r} was not found.")
    err = capsys.readouterr().err
    assert f"--nuclei: {path!r} was not found." in err
