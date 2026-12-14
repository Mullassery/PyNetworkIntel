"""Tests for CVEChecker's NVD API integration, using mocked HTTP responses.

The pre-existing test suite explicitly avoided exercising `_query_nvd` /
`get_cves_for_service` ("won't actually query NVD due to rate limiting").
These tests mock `requests.get` so the actual query/parsing/caching logic
gets real coverage without hitting the network or being rate-limited.
"""

import time
from unittest.mock import MagicMock, patch

import pytest
import requests

from pynetworkintel.analysis.cve import CVEChecker, CVELookupError
from pynetworkintel.models import Device, FindingType, Severity


def make_nvd_response(cve_id="CVE-2021-41617", score=7.0, description="Test vuln"):
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": description}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": score, "vectorString": "..."}}
                        ]
                    },
                }
            }
        ]
    }


@pytest.fixture
def checker(tmp_path):
    # rate_limit_delay=0 so tests don't actually sleep; isolate the disk cache
    # so a developer's real ~/.pynetworkintel cache cannot change test results.
    return CVEChecker(rate_limit_delay=0, cache_path=str(tmp_path / "cve_cache.json"))


class TestQueryNVD:
    def test_query_nvd_parses_cves_from_response(self, checker):
        mock_response = MagicMock()
        mock_response.json.return_value = make_nvd_response()
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response) as mock_get:
            cves = checker._query_nvd("OpenSSH 8.2p1")

        assert len(cves) == 1
        assert cves[0]["id"] == "CVE-2021-41617"
        assert cves[0]["cvss_score"] == 7.0
        assert cves[0]["description"] == "Test vuln"

        mock_get.assert_called_once()
        called_args, called_kwargs = mock_get.call_args
        assert called_kwargs["params"]["keywordSearch"] == "OpenSSH 8.2p1"

    def test_query_nvd_handles_multiple_results(self, checker):
        response_data = {
            "vulnerabilities": [
                {"cve": {"id": "CVE-2021-0001", "descriptions": [{"value": "a"}], "metrics": {}}},
                {"cve": {"id": "CVE-2021-0002", "descriptions": [{"value": "b"}], "metrics": {}}},
            ]
        }
        mock_response = MagicMock()
        mock_response.json.return_value = response_data
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response):
            cves = checker._query_nvd("Apache")

        assert {c["id"] for c in cves} == {"CVE-2021-0001", "CVE-2021-0002"}

    def test_query_nvd_skips_entries_without_cve_id(self, checker):
        response_data = {"vulnerabilities": [{"cve": {"descriptions": [], "metrics": {}}}]}
        mock_response = MagicMock()
        mock_response.json.return_value = response_data
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response):
            cves = checker._query_nvd("something")

        assert cves == []

    def test_query_nvd_empty_vulnerabilities(self, checker):
        mock_response = MagicMock()
        mock_response.json.return_value = {"vulnerabilities": []}
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response):
            cves = checker._query_nvd("NoSuchService 1.0")

        assert cves == []

    def test_query_nvd_request_exception_raises_lookup_error(self, checker):
        with (
            patch("requests.get", side_effect=requests.RequestException("network down")),
            pytest.raises(CVELookupError, match="network down"),
        ):
            checker._query_nvd("OpenSSH")

    def test_query_nvd_http_error_raises_lookup_error(self, checker):
        mock_response = MagicMock()
        mock_response.raise_for_status.side_effect = requests.HTTPError("500")

        with (
            patch("requests.get", return_value=mock_response),
            pytest.raises(CVELookupError, match="500"),
        ):
            checker._query_nvd("OpenSSH")

    def test_failed_lookup_is_recorded_and_not_cached(self, checker):
        with patch("requests.get", side_effect=requests.RequestException("network down")):
            assert checker.get_cves_for_service("ssh", "8.2p1") == []
        [(target, reason)] = checker.unchecked
        assert target == "ssh:8.2p1" and "network down" in reason
        assert "ssh:8.2p1" not in checker._disk_cache
        assert "ssh:8.2p1" not in checker._cache

    def test_query_nvd_falls_back_to_cvss_v2(self, checker):
        response_data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2010-0001",
                        "descriptions": [{"value": "old vuln"}],
                        "metrics": {
                            "cvssMetricV20": [{"cvssData": {"baseScore": 5.0}}]
                        },
                    }
                }
            ]
        }
        mock_response = MagicMock()
        mock_response.json.return_value = response_data
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response):
            cves = checker._query_nvd("legacy service")

        assert cves[0]["cvss_score"] == 5.0

    def test_respects_rate_limit(self):
        checker = CVEChecker(rate_limit_delay=0.2)
        checker.last_request_time = time.time()

        mock_response = MagicMock()
        mock_response.json.return_value = {"vulnerabilities": []}
        mock_response.raise_for_status.return_value = None

        start = time.time()
        with patch("requests.get", return_value=mock_response):
            checker._query_nvd("anything")
        elapsed = time.time() - start

        assert elapsed >= 0.15  # allow small scheduling slack


class TestGetCVEsForService:
    def test_get_cves_uses_service_keyword_mapping(self, checker):
        mock_response = MagicMock()
        mock_response.json.return_value = make_nvd_response()
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response) as mock_get:
            checker.get_cves_for_service("ssh", "8.2p1")

        called_kwargs = mock_get.call_args.kwargs
        assert called_kwargs["params"]["keywordSearch"] == "OpenSSH 8.2p1"

    def test_get_cves_caches_result(self, checker):
        mock_response = MagicMock()
        mock_response.json.return_value = make_nvd_response()
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response) as mock_get:
            first = checker.get_cves_for_service("nginx", "1.18.0")
            second = checker.get_cves_for_service("nginx", "1.18.0")

        assert first == second
        # Only one real HTTP call should have been made; the second call hits the cache
        assert mock_get.call_count == 1

    def test_get_cves_unknown_service_uses_name_as_keyword(self, checker):
        mock_response = MagicMock()
        mock_response.json.return_value = {"vulnerabilities": []}
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response) as mock_get:
            checker.get_cves_for_service("some-custom-daemon", "3.1")

        called_kwargs = mock_get.call_args.kwargs
        assert called_kwargs["params"]["keywordSearch"] == "some-custom-daemon 3.1"

    def test_get_cves_records_exceptions_and_returns_empty(self, checker):
        with patch.object(checker, "_query_nvd", side_effect=RuntimeError("boom")):
            result = checker.get_cves_for_service("ssh", "1.0")
        assert result == []
        assert checker.unchecked == [("ssh:1.0", "NVD lookup failed: boom")]


class TestCheckDevice:
    def test_check_device_creates_findings_from_cves(self, checker):
        device = Device(ip="10.0.0.5", hostname="db1")
        device.add_service(port=5432, name="postgresql", version="12.1")

        mock_response = MagicMock()
        mock_response.json.return_value = make_nvd_response(
            cve_id="CVE-2022-1234", score=9.1, description="Critical RCE"
        )
        mock_response.raise_for_status.return_value = None

        with patch("requests.get", return_value=mock_response):
            findings = checker.check_device(device)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.cve_id == "CVE-2022-1234"
        assert finding.severity == Severity.CRITICAL
        assert finding.finding_type == FindingType.CVE
        assert "10.0.0.5" in finding.device

    def test_check_device_skips_services_without_version(self, checker):
        device = Device(ip="10.0.0.6")
        device.add_service(port=80, name="http", version=None)

        with patch("requests.get") as mock_get:
            findings = checker.check_device(device)

        mock_get.assert_not_called()
        assert findings == []

    def test_check_device_no_services(self, checker):
        device = Device(ip="10.0.0.7")
        assert checker.check_device(device) == []


class TestDiskCacheAndOffline:
    def test_disk_cache_round_trip_avoids_second_request(self, tmp_path):
        cache_path = tmp_path / "cve_cache.json"
        first = CVEChecker(rate_limit_delay=0, cache_path=str(cache_path), cache_ttl=3600)
        response = MagicMock()
        response.json.return_value = make_nvd_response()
        response.raise_for_status.return_value = None

        with patch("requests.get", return_value=response):
            cves = first.get_cves_for_service("ssh", "8.2p1")
        assert cves[0]["id"] == "CVE-2021-41617"
        assert cache_path.is_file()

        second = CVEChecker(rate_limit_delay=0, cache_path=str(cache_path), cache_ttl=3600)
        with patch("requests.get", side_effect=AssertionError("network must not be used")):
            cached = second.get_cves_for_service("ssh", "8.2p1")
        assert cached[0]["id"] == "CVE-2021-41617"

    def test_offline_without_cache_returns_empty_without_request(self, tmp_path):
        checker = CVEChecker(
            rate_limit_delay=0,
            cache_path=str(tmp_path / "missing.json"),
            offline=True,
        )
        with patch("requests.get", side_effect=AssertionError("network must not be used")):
            assert checker.get_cves_for_service("ssh", "9.0") == []
        assert checker.unchecked[0][0] == "ssh:9.0"
