"""``--output paif``: network findings handed to the pipeline family as PAIF.

The scanner and pipeline are stubbed: nothing is scanned.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from pynetworkintel import cli
from pynetworkintel.models import Device, FindingType, ScanResult, SecurityFinding, Severity
from pynetworkintel.paif_report import PaifInputError, host_of, parse_same_as

SCHEMA = json.loads((Path(__file__).parent / "paif-1.0.schema.json").read_text())


def _validate(doc: dict) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(doc, SCHEMA)


def _result() -> dict:
    db = Device(ip="10.0.0.5", hostname="db1")
    db.add_service(port=5432, name="postgresql", version="12.1")
    findings = [
        SecurityFinding(
            device="10.0.0.5 (db1)",
            finding_type=FindingType.CVE,
            severity=Severity.CRITICAL,
            title="postgresql 12.1 - CVE-2023-0001",
            description="Remote code execution",
            evidence="postgresql 12.1 on 5432",
            recommendation="Upgrade PostgreSQL",
            business_impact="Database takeover",
            cve_id="CVE-2023-0001",
            cvss_score=9.8,
        ),
        SecurityFinding(
            device="10.0.0.5 (db1)",
            finding_type=FindingType.CONFIGURATION,
            severity=Severity.HIGH,
            title="SSH Password Authentication Enabled",
            description="Password logins allowed",
            evidence="PasswordAuthentication yes",
            recommendation="Use keys only",
            business_impact="Brute force",
        ),
    ]
    scan = ScanResult(devices=[db], findings=findings)
    scan.coverage_gaps.append(
        {
            "check": "cve",
            "device": "10.0.0.9",
            "target": "nginx:1.18",
            "reason": "NVD lookup failed: timeout",
        }
    )
    return {**scan.to_dict(), "summary": {}}


class _FakePipeline:
    def __init__(self, **_kwargs):
        pass

    def run(self, target, grab_configs=True, summarize=False):
        return _result()


def _run(monkeypatch, capsys, *argv):
    monkeypatch.setattr(cli, "Pipeline", _FakePipeline)
    monkeypatch.setattr(sys, "argv", ["pynetworkintel", *argv])
    code = cli.main()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_analyze_writes_valid_paif_with_links(monkeypatch, capsys):
    code, out, _ = _run(
        monkeypatch,
        capsys,
        "analyze",
        "10.0.0.0/24",
        "--i-am-authorized",
        "--output",
        "paif",
        "--same-as",
        "10.0.0.5=postgres.instance:warehouse",
    )
    doc = json.loads(out)  # stdout is only the document: progress goes to stderr
    _validate(doc)
    assert code == 1  # critical CVE >= default --fail-on high
    by_rule = {f["rule_id"]: f for f in doc["findings"]}
    cve = by_rule["NETINTEL.CVE"]
    assert cve["resource"] == {"id": "host:10.0.0.5", "type": "host", "name": "db1"}
    assert cve["evidence"]["cve_id"] == "CVE-2023-0001"
    assert {"id": "postgres.instance:warehouse", "relation": "same_as"} in cve["related_resources"]
    assert "NETINTEL.CONFIGURATION.SSH_PASSWORD_AUTHENTICATION_ENABLED" in by_rule
    gap = by_rule["NETINTEL.CVE.NOT_CHECKED"]
    assert gap["resource"]["id"] == "host:10.0.0.9" and "timeout" in gap["message"]
    assert doc["scope"] == {"mode": "snapshot", "key": "network:10.0.0.0/24"}


def test_analyze_json_stdout_is_parseable(monkeypatch, capsys):
    code, out, err = _run(
        monkeypatch, capsys, "analyze", "10.0.0.0/24", "--i-am-authorized", "--output", "json"
    )
    assert code == 0
    assert json.loads(out)["coverage_gaps"][0]["target"] == "nginx:1.18"
    assert "Analyzing" in err


def test_analyze_sarif_is_reachable(monkeypatch, capsys):
    _code, out, _ = _run(
        monkeypatch, capsys, "analyze", "10.0.0.0/24", "--i-am-authorized", "--output", "sarif"
    )
    assert len(json.loads(out)["runs"][0]["results"]) == 2


def test_paif_file_and_usage_errors(monkeypatch, capsys, tmp_path):
    out_file = tmp_path / "net.paif.json"
    code, _, _ = _run(
        monkeypatch,
        capsys,
        "analyze",
        "10.0.0.0/24",
        "--i-am-authorized",
        "--output",
        "paif",
        "--output-file",
        str(out_file),
        "--fail-on",
        "never",
    )
    assert code == 0
    _validate(json.loads(out_file.read_text()))
    code, _, err = _run(
        monkeypatch,
        capsys,
        "analyze",
        "10.0.0.0/24",
        "--i-am-authorized",
        "--output",
        "paif",
        "--same-as",
        "10.0.0.5",
    )
    assert code == 2 and "HOST=<type>:<name>" in err
    code, _, err = _run(
        monkeypatch,
        capsys,
        "analyze",
        "10.0.0.0/24",
        "--i-am-authorized",
        "--same-as",
        "10.0.0.5=host:x",
    )
    assert code == 2 and "--output paif" in err


def test_helpers():
    assert host_of("10.0.0.5 (unknown)") == ("10.0.0.5", "")
    assert host_of("example.org") == ("example.org", "")
    assert parse_same_as(["db1=dataset:orders", "db1=postgres.instance:w"]) == {
        "db1": ["dataset:orders", "postgres.instance:w"]
    }
    with pytest.raises(PaifInputError):
        parse_same_as(["=dataset:x"])
