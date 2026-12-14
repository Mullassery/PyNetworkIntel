"""Tests for security analysis engines."""

from pynetworkintel.analysis import RuleChecker
from pynetworkintel.analysis.cve import CVEChecker
from pynetworkintel.models import Device, Severity


class TestRuleChecker:
    def test_create_rule_checker(self):
        checker = RuleChecker()
        assert len(checker.rules) > 0

    def test_detect_ssh_password_auth(self):
        checker = RuleChecker()

        device = Device(ip="192.168.1.1", device_type="linux")
        device.add_config(
            "/etc/ssh/sshd_config",
            "PasswordAuthentication yes\nPort 22",
            "linux"
        )

        findings = checker.check_device(device)
        assert len(findings) > 0

        # Should find SSH password auth vulnerability
        ssh_finding = next(
            (f for f in findings if "password" in f.title.lower()),
            None
        )
        assert ssh_finding is not None
        assert ssh_finding.severity == Severity.HIGH

    def test_detect_telnet(self):
        checker = RuleChecker()

        device = Device(ip="192.168.1.1", device_type="linux")
        device.add_config(
            "/etc/iptables/rules",
            "-A INPUT -p tcp --dport 23 -j ACCEPT",
            "linux"
        )

        findings = checker.check_device(device)
        telnet_finding = next(
            (f for f in findings if "telnet" in f.title.lower()),
            None
        )
        assert telnet_finding is not None, "the Telnet rule must match an iptables-save line"
        assert telnet_finding.severity == Severity.CRITICAL

    def test_firewall_rules_match_both_dump_formats(self):
        checker = RuleChecker()
        cases = {
            # iptables -L -n: ACCEPT first, "dpt:" port
            "ACCEPT     tcp  --  0.0.0.0/0  0.0.0.0/0  tcp dpt:21": "FTP service is accessible",
            # iptables-save: port before "-j ACCEPT"; no -s means any source
            "-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT": "Firewall allows wide open access",
            "-A INPUT -s 10.0.0.0/8 -p tcp --dport 3306 -j ACCEPT": "Database port",
        }
        for line, title in cases.items():
            device = Device(ip="192.168.1.1", device_type="linux")
            device.add_config("/etc/iptables/rules", line, "linux")
            titles = [f.title for f in checker.check_device(device)]
            assert any(t.startswith(title) for t in titles), (line, titles)

    def test_firewall_rules_ignore_drop_and_restricted_sources(self):
        checker = RuleChecker()
        device = Device(ip="192.168.1.1", device_type="linux")
        device.add_config(
            "/etc/iptables/rules",
            "-A INPUT -p tcp --dport 23 -j DROP\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT",
            "linux",
        )
        titles = [f.title for f in checker.check_device(device)]
        assert not any("Telnet" in t or "wide open" in t for t in titles), titles

    def test_no_violations(self):
        checker = RuleChecker()

        device = Device(ip="192.168.1.1", device_type="linux")
        device.add_config(
            "/etc/ssh/sshd_config",
            "PasswordAuthentication no\nPubkeyAuthentication yes",
            "linux"
        )

        findings = checker.check_device(device)
        # Should not find SSH password auth issue
        ssh_findings = [f for f in findings if "password" in f.title.lower()]
        assert len(ssh_findings) == 0

    def test_extract_evidence(self):
        checker = RuleChecker()
        rule = checker.rules[0]

        device = Device(ip="192.168.1.1", device_type="linux")
        device.add_config(
            "/etc/ssh/sshd_config",
            "PasswordAuthentication yes",
            "linux"
        )

        evidence = checker._extract_evidence(device, rule)
        assert "PasswordAuthentication" in evidence or evidence == "Check failed for SSH with password authentication enabled"


class TestCVEChecker:
    def test_create_cve_checker(self):
        checker = CVEChecker()
        assert checker is not None

    def test_cvss_to_severity(self):
        assert CVEChecker._cvss_to_severity(9.5) == Severity.CRITICAL
        assert CVEChecker._cvss_to_severity(7.5) == Severity.HIGH
        assert CVEChecker._cvss_to_severity(5.0) == Severity.MEDIUM
        assert CVEChecker._cvss_to_severity(2.0) == Severity.LOW
        assert CVEChecker._cvss_to_severity(None) == Severity.MEDIUM

    def test_cache_cves(self):
        checker = CVEChecker()
        # Note: This won't actually query NVD due to rate limiting
        # but tests the cache mechanism
        assert len(checker._cache) == 0
