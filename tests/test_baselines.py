"""Coverage for the baselines/ module (formerly ml/) (statistical baseline & anomaly logic).

This module is shipped but lighter-tested than the core discovery/analysis
path (see pynetworkintel/baselines/__init__.py docstring). These are pure-logic
tests with synthetic data - no real network/ML dependency involved.
"""

import warnings
from datetime import datetime, timedelta

import pytest

from pynetworkintel.baselines import anomaly as anomaly_mod
from pynetworkintel.baselines.anomaly import AnomalyDetector
from pynetworkintel.baselines.behavioral import BehavioralBaseline, DeviceBaseline
from pynetworkintel.baselines.predictive import PredictiveAnalyzer


class TestAnomalyDetector:
    def test_no_baseline_data_returns_no_anomaly(self):
        detector = AnomalyDetector()
        is_anomaly, score, message = detector.detect_port_scan_activity("dev1", [22, 80])
        assert is_anomaly is False
        assert score == 0.0

    def test_normal_port_activity_not_flagged(self):
        detector = AnomalyDetector()
        detector.record_traffic("dev1", {"ports": [22, 80, 443]})
        is_anomaly, score, message = detector.detect_port_scan_activity("dev1", [22, 80])
        assert is_anomaly is False

    def test_large_new_port_ratio_flagged_as_scan(self):
        detector = AnomalyDetector(threshold=0.7)
        detector.record_traffic("dev1", {"ports": [22]})
        # 9 of 10 current ports are new -> ratio 0.9 > 0.5 threshold in the detector
        current_ports = [22, *list(range(1000, 1009))]
        is_anomaly, score, message = detector.detect_port_scan_activity("dev1", current_ports)
        assert is_anomaly is True
        assert score == 0.95

    def test_bandwidth_anomaly_needs_min_samples(self):
        detector = AnomalyDetector()
        for _ in range(3):
            detector.record_traffic("dev1", {"bandwidth": 100})
        is_anomaly, score, message = detector.detect_bandwidth_anomaly("dev1", 100)
        assert is_anomaly is False
        assert "Insufficient" in message

    def test_bandwidth_anomaly_detects_outlier(self):
        detector = AnomalyDetector()
        for bw in [100, 102, 98, 101, 99, 100, 103]:
            detector.record_traffic("dev1", {"bandwidth": bw})
        is_anomaly, score, message = detector.detect_bandwidth_anomaly("dev1", 5000)
        assert is_anomaly is True


class TestBehavioralBaseline:
    def test_record_activity_creates_baseline(self):
        baseline = BehavioralBaseline()
        baseline.record_device_activity("dev1", "server", {"port": 22})
        assert "dev1" in baseline.baselines
        assert len(baseline.baselines["dev1"].activity_history) == 1

    def test_record_port_activity(self):
        baseline = BehavioralBaseline()
        baseline.record_port_activity("dev1", "server", 443)
        assert "dev1" in baseline.baselines


class TestPredictiveAnalyzer:
    def test_no_history_returns_no_predictions(self):
        analyzer = PredictiveAnalyzer()
        assert analyzer.predict_future_vulnerabilities("dev1") == []

    def test_single_record_insufficient_for_prediction(self):
        analyzer = PredictiveAnalyzer()
        analyzer.record_vulnerability("dev1", "high", "cve")
        assert analyzer.predict_future_vulnerabilities("dev1") == []

    def test_predictions_generated_with_enough_history(self):
        analyzer = PredictiveAnalyzer()
        analyzer.record_vulnerability("dev1", "high", "cve")
        analyzer.record_vulnerability("dev1", "medium", "cve")
        analyzer.record_vulnerability("dev1", "critical", "cve")
        predictions = analyzer.predict_future_vulnerabilities("dev1", days_ahead=5)
        # May be empty if discovery_rate computes to 0, but should not error
        assert isinstance(predictions, list)


# --------------------------------------------------------------------------
# Broader coverage (2026-12-13): every detector branch, plus regressions for
# bugs fixed in the same pass.
# --------------------------------------------------------------------------


class TestDeprecatedMlAlias:
    def test_old_paths_resolve_to_same_objects_with_warning(self):
        import importlib
        import sys

        for name in [
            m for m in sys.modules if m == "pynetworkintel.ml" or m.startswith("pynetworkintel.ml.")
        ]:
            del sys.modules[name]
        with pytest.warns(DeprecationWarning, match="pynetworkintel.baselines"):
            ml = importlib.import_module("pynetworkintel.ml")
        from pynetworkintel.ml.anomaly import AnomalyDetector as Old

        assert Old is AnomalyDetector
        assert ml.BehavioralBaseline is BehavioralBaseline
        assert sys.modules["pynetworkintel.ml.predictive"].PredictiveAnalyzer is PredictiveAnalyzer


class TestAnomalyDetectorBranches:
    def test_get_anomalies_returns_flagged_results(self):
        """Regression: self.anomalies was never written, so this was always []."""
        d = AnomalyDetector(threshold=0.7)
        d.record_traffic("dev1", {"ports": [22]})
        d.detect_port_scan_activity("dev1", [22, *range(2000, 2010)])
        d.detect_connection_anomaly("dev1", "0.0.0.0", 9)
        d.detect_connection_anomaly("other", "0.0.0.0", 9)  # no baseline -> not flagged

        found = d.get_anomalies("dev1")
        assert [a["type"] for a in found] == ["port_scan", "connection"]
        assert found[0]["anomaly_score"] >= found[1]["anomaly_score"]
        assert d.get_anomalies("dev1", limit=1) == found[:1]
        assert d.get_anomalies("nobody") == []

    def test_below_threshold_is_reported_but_not_recorded(self):
        d = AnomalyDetector(threshold=0.99)
        d.record_traffic("dev1", {"ports": [22]})
        is_anomaly, score, _ = d.detect_port_scan_activity("dev1", [22, *range(3000, 3010)])
        assert (is_anomaly, score) == (False, 0.95)
        assert d.get_anomalies("dev1") == []

    def test_port_scan_edge_cases(self):
        d = AnomalyDetector()
        d.historical_data["empty"] = []
        assert d.detect_port_scan_activity("empty", [1]) == (False, 0.0, "Insufficient data")
        d.record_traffic("dev1", {"port": 80})
        d.record_traffic("dev1", {"ports": [443]})
        assert d.detect_port_scan_activity("dev1", [80, 443])[2] == "Normal port activity"
        # 1 new of 3 -> ratio 0.33, below the 0.5 cut-off
        assert d.detect_port_scan_activity("dev1", [80, 443, 8080]) == (
            False,
            0.2,
            "Normal port variation",
        )

    def test_bandwidth_all_branches(self):
        d = AnomalyDetector()
        assert d.detect_bandwidth_anomaly("x", 1)[2] == "No baseline data"
        for _ in range(5):
            d.record_traffic("flat", {"bandwidth": 100})
        assert d.detect_bandwidth_anomaly("flat", 500)[2] == "No variation in baseline"

        for bw in [100, 102, 98, 101, 99, 100]:
            d.record_traffic("dev", {"bandwidth": bw})
        assert d.detect_bandwidth_anomaly("dev", 100)[1] == 0.2
        assert d.detect_bandwidth_anomaly("dev", 103)[2] == "Bandwidth slightly elevated"
        is_anomaly, score, msg = d.detect_bandwidth_anomaly("dev", 1000)
        assert is_anomaly and score == 0.95 and "std devs" in msg

    def test_timing_anomaly(self):
        d = AnomalyDetector()
        assert d.detect_timing_anomaly("x")[2] == "No baseline data"
        for _ in range(3):
            d.record_traffic("few", {})
        assert d.detect_timing_anomaly("few")[2] == "Insufficient data"

        night = datetime(2026, 1, 1, 3, 0)
        day = datetime(2026, 1, 1, 11, 0)
        for i in range(10):
            d.record_traffic("owl", {"timestamp": night if i < 7 else day})
            d.record_traffic("clerk", {"timestamp": day})
        is_anomaly, score, _ = d.detect_timing_anomaly("owl")
        assert is_anomaly and score == 0.75
        assert d.detect_timing_anomaly("clerk") == (False, 0.2, "Normal activity hours")

        d.historical_data["nostamp"] = [{} for _ in range(10)]
        assert d.detect_timing_anomaly("nostamp")[2] == "No timestamp data"

    def test_connection_anomaly(self):
        d = AnomalyDetector()
        assert d.detect_connection_anomaly("x", "1.1.1.1", 53)[2] == "No baseline data"
        d.record_traffic("dev", {"dest_ip": "8.8.8.8", "dest_port": 53})
        assert d.detect_connection_anomaly("dev", "8.8.8.8", 53) == (
            False,
            0.1,
            "Known destination",
        )
        assert d.detect_connection_anomaly("dev", "1.1.1.1", 53)[1] == 0.3
        assert d.detect_connection_anomaly("dev", "127.0.0.1", 4444)[0] is True

    def test_protocol_anomaly(self):
        d = AnomalyDetector()
        assert d.detect_protocol_anomaly("x", "ssh")[2] == "No baseline data"
        d.record_traffic("iot_cam", {"protocol": "rtsp"})
        d.record_traffic("laptop", {"protocol": "https"})
        assert d.detect_protocol_anomaly("iot_cam", "rtsp")[2] == "Known protocol"
        assert d.detect_protocol_anomaly("iot_cam", "ssh")[0] is True
        assert d.detect_protocol_anomaly("laptop", "ssh") == (
            False,
            0.2,
            "New protocol (not suspicious)",
        )

    def test_analyze_traffic_pattern(self):
        d = AnomalyDetector()
        assert d.analyze_traffic_pattern("x") == {"status": "no_data"}
        d.historical_data["empty"] = []
        assert d.analyze_traffic_pattern("empty") == {"status": "no_data"}
        d.record_traffic("dev", {"protocol": "tcp", "port": 80, "bandwidth": 10})
        d.record_traffic("dev", {"protocol": "tcp", "port": 80, "bandwidth": 30})
        d.record_traffic("dev", {"protocol": "udp", "port": 53})
        out = d.analyze_traffic_pattern("dev")
        assert out["most_common_protocol"] == "tcp"
        assert out["most_common_port"] == 80
        assert out["average_bandwidth"] == 20
        assert out["max_bandwidth"] == 30
        assert (out["unique_protocols"], out["unique_ports"], out["total_records"]) == (2, 2, 3)

    @pytest.mark.parametrize(
        ("ip", "suspicious"),
        [
            ("0.0.0.0", True),
            ("255.255.255.255", True),
            ("127.0.0.1", True),
            ("127.8.8.8", True),
            ("169.254.1.1", True),
            ("224.0.0.1", True),
            ("240.0.0.1", True),
            ("::1", True),
            # RFC 1918 used to be inconsistent: 10/8 flagged, 172.16/12 and
            # 192.168/16 not. Private ranges are normal internal targets.
            ("10.0.0.5", False),
            ("172.16.0.5", False),
            ("192.168.1.5", False),
            ("8.8.8.8", False),
            ("example.com", False),
        ],
    )
    def test_suspicious_destination(self, ip, suspicious):
        assert anomaly_mod.AnomalyDetector._is_suspicious_destination(ip) is suspicious


class TestBehavioralBaselineBranches:
    def _established(self, n=10):
        b = BehavioralBaseline(min_samples=n)
        for _ in range(n // 2):
            b.record_port_activity("srv", "server", 443)
            b.record_service_activity("srv", "server", "https")
        return b

    def test_status_lifecycle(self):
        b = BehavioralBaseline(min_samples=4)
        assert b.get_baseline_status("srv") == {"status": "not_established"}
        b.record_port_activity("srv", "server", 22)
        status = b.get_baseline_status("srv")
        assert status["status"] == "establishing" and status["confidence_percentage"] == 25.0
        for _ in range(3):
            b.record_port_activity("srv", "server", 22)
        status = b.get_baseline_status("srv")
        assert status["status"] == "established"
        assert status["common_ports"] == [{"port": 22, "count": 4}]
        assert status["common_services"] == []

    def test_port_counted_once_per_record(self):
        """Regression: record_port_activity used to be the only path that
        counted ports; generic activity with a port was ignored."""
        b = BehavioralBaseline()
        b.record_port_activity("d", "t", 22)
        b.record_device_activity("d", "t", {"port": 8080, "service": "http"})
        assert b.baselines["d"].port_patterns == {22: 1, 8080: 1}
        assert b.baselines["d"].service_patterns == {"http": 1}

    def test_replayed_timestamp_drives_hour_pattern(self):
        b = BehavioralBaseline()
        b.record_device_activity("d", "t", {"timestamp": datetime(2026, 1, 1, 4, 0)})
        assert b.baselines["d"].time_based_patterns == {"hour_4": 1}

    def test_detect_anomalies(self):
        b = BehavioralBaseline(min_samples=10)
        assert b.detect_anomalies("srv", {"port": 1}) == []
        b.record_port_activity("srv", "server", 443)
        assert b.detect_anomalies("srv", {"port": 1}) == []  # not established yet

        b = self._established()
        assert b.detect_anomalies("srv", {"port": 443, "service": "https"}) == []
        found = b.detect_anomalies("srv", {"port": 23, "service": "telnet"})
        assert [(a["type"], a["anomaly_score"]) for a in found] == [
            ("unusual_port", 0.8),
            ("unusual_service", 0.7),
        ]

    def test_fingerprint_and_compare(self):
        b = self._established()
        b.record_port_activity("ws", "workstation", 443)
        b.record_port_activity("ws", "workstation", 3389)
        b.record_service_activity("ws", "workstation", "rdp")

        assert b.get_device_fingerprint("nope") == {}
        fp = b.get_device_fingerprint("srv")
        assert fp["port_profile"] == [(443, 5)]
        assert fp["activity_count"] == 10
        assert fp["baseline_confidence"] == pytest.approx(0.1)

        assert "error" in b.compare_baselines("srv", "nope")
        cmp = b.compare_baselines("srv", "ws")
        assert cmp["port_similarity"] == 0.5
        assert cmp["service_similarity"] == 0.0
        assert cmp["overall_similarity"] == 0.25
        assert cmp["shared_ports"] == [443]

    def test_similarity_edges(self):
        sim = BehavioralBaseline._calculate_similarity
        assert sim(set(), set()) == 1.0
        assert sim({1}, set()) == 0.0
        assert sim({1, 2}, {2, 3}) == pytest.approx(1 / 3)

    def test_fleet_statistics(self):
        assert BehavioralBaseline().get_fleet_statistics() == {"total_devices": 0}
        b = self._established()
        b.record_port_activity("ws", "workstation", 443)
        stats = b.get_fleet_statistics()
        assert stats["total_devices"] == 2
        assert stats["established_baselines"] == 1
        assert stats["establishing_baselines"] == 1
        assert stats["most_common_ports"][0] == (443, 6)
        assert stats["most_common_services"] == [("https", 5)]
        assert stats["total_activities_recorded"] == 11

    def test_device_baseline_defaults(self):
        db = DeviceBaseline("d", "t")
        assert db.port_patterns == {} and db.baseline_confidence == 0.0


class TestPredictiveAnalyzerBranches:
    T0 = datetime(2026, 1, 1)

    def test_same_day_burst_is_not_projected(self):
        """Regression: 2 findings in one day used to project 60 in 30 days."""
        a = PredictiveAnalyzer()
        a.record_vulnerability("d", "high", "cve", timestamp=self.T0)
        a.record_vulnerability("d", "high", "cve", timestamp=self.T0 + timedelta(hours=3))
        assert a.predict_future_vulnerabilities("d", days_ahead=30) == []

    def test_fractional_day_rate_and_projection(self):
        a = PredictiveAnalyzer()
        for h in (0, 18, 36):
            a.record_vulnerability("d", "medium", "cve", timestamp=self.T0 + timedelta(hours=h))
        assert PredictiveAnalyzer._calculate_discovery_rate(a.historical_risks["d"]) == 2.0
        preds = a.predict_future_vulnerabilities("d", days_ahead=3)
        assert [p["predicted_vulnerabilities"] for p in preds] == [2.0, 4.0, 6.0]
        assert [p["risk_level"] for p in preds] == ["medium", "medium", "high"]
        assert preds[0]["confidence"] == pytest.approx(0.8)
        assert a.predictions["d"] == preds

    def test_risk_from_count_levels(self):
        f = PredictiveAnalyzer._get_risk_from_count
        assert [f(0), f(2), f(5), f(10)] == ["low", "medium", "high", "critical"]

    def test_severity_trends(self):
        a = PredictiveAnalyzer()
        assert a.predict_severity_trends("d") == {"status": "insufficient_data"}
        a.record_vulnerability("d", "low", "x")
        assert a.predict_severity_trends("d") == {"status": "insufficient_data"}
        a.record_vulnerability("d", "high", "x")
        out = a.predict_severity_trends("d")
        assert out["trend"] == "insufficient_data"
        assert out["high_percentage"] == 50.0
        assert out["recommendation"] == "Continue regular maintenance schedule"

        for sev in ("low", "critical", "critical", "critical"):
            a.record_vulnerability("d", sev, "x")
        out = a.predict_severity_trends("d")
        assert out["trend"] == "worsening"
        assert out["recommendation"] == "Address critical vulnerabilities immediately"

        a.record_vulnerability("d", "unknown-severity", "x")  # ignored in counts
        assert sum(a.predict_severity_trends("d")["severity_distribution"].values()) == 6

    def test_severity_trend_directions_and_recommendations(self):
        trend = PredictiveAnalyzer._analyze_severity_trend
        crit, low = {"severity": "critical"}, {"severity": "low"}
        assert trend([crit, crit, crit, low, low, low]) == "improving"
        assert trend([low, low, low, low]) == "stable"
        rec = PredictiveAnalyzer._get_severity_recommendation
        assert rec({"critical": 0, "high": 3}) == "Prioritize patching high-severity issues"

    def test_patch_urgency(self):
        a = PredictiveAnalyzer()
        assert a.predict_patch_urgency("new", 3.0)["urgency_level"] == "low"
        for _ in range(5):
            a.record_vulnerability("d", "high", "x")
        a.record_vulnerability("d", "high", "x", timestamp=datetime.now() - timedelta(days=90))
        out = a.predict_patch_urgency("d", 6.0)  # 5 recent -> x1.5 = 9.0
        assert out["urgency_score"] == pytest.approx(9.0)
        assert out["urgency_level"] == "critical"
        assert out["estimated_days_to_critical"] == 1
        assert out["recommendation"] == "Patch immediately (same day)"
        assert a.predict_patch_urgency("d", 20.0)["urgency_score"] == 10.0

    @pytest.mark.parametrize(
        ("score", "level", "days", "rec"),
        [
            (8.0, "critical", 3, "Patch immediately (same day)"),
            (6.5, "high", 7, "Patch within 24-48 hours"),
            (4.5, "medium", 30, "Schedule patching within 1 week"),
            (1.0, "low", 30, "Regular maintenance cycle acceptable"),
        ],
    )
    def test_urgency_tables(self, score, level, days, rec):
        assert PredictiveAnalyzer._get_urgency_level(score) == level
        assert PredictiveAnalyzer._estimate_days_to_critical(score) == days
        assert PredictiveAnalyzer._get_patch_recommendation(score) == rec

    def test_device_risk_score(self):
        a = PredictiveAnalyzer()
        low = a.predict_device_risk_score("d", {})
        assert (low["risk_score"], low["risk_level"]) == (0.0, "low")
        assert low["mitigation_priority"].startswith("P4")

        for _ in range(10):
            a.record_vulnerability("d", "high", "x")
        out = a.predict_device_risk_score(
            "d", {"uptime_days": 400, "open_ports": 60, "services": list("abcdefghijklmnop")}
        )
        assert out["risk_score"] == 100
        assert out["risk_level"] == "critical"
        assert out["mitigation_priority"].startswith("P1")
        assert out["contributing_factors"] == [
            "High uptime without patches",
            "Large number of open ports",
            "Multiple services running",
        ]

    @pytest.mark.parametrize(("score", "level", "prio"), [(60, "high", "P2"), (30, "medium", "P3")])
    def test_risk_levels(self, score, level, prio):
        assert PredictiveAnalyzer._get_risk_level(score) == level
        assert PredictiveAnalyzer._get_mitigation_priority(score).startswith(prio)

    def test_attack_surface_forecast(self):
        a = PredictiveAnalyzer()
        assert a.forecast_attack_surface_growth(["d"]) == {
            "current_surface": 0,
            "forecast": "insufficient_data",
        }
        for _ in range(100):
            a.record_vulnerability("d", "low", "x")
        out = a.forecast_attack_surface_growth(["d", "missing"], days_ahead=60)
        assert out["current_surface"] == 100
        assert [m["projected_vulnerabilities"] for m in out["monthly_forecast"]] == [105, 110]
        assert out["monthly_forecast"][0]["estimated_critical"] == 10


def test_no_stray_warnings_from_baselines_import():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        import pynetworkintel.baselines  # noqa: F401
