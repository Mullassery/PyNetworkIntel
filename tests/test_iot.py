"""Basic coverage for the iot/ module (protocol/vulnerability analysis).

Real socket-based device probing (discovery.py) is not exercised here since
it requires actual network access; these tests cover the pure-logic
protocol/vulnerability analysis pieces instead.
"""

import socket
import sys
import types
from typing import ClassVar

import pytest

from pynetworkintel.iot import IoTDeviceDiscovery
from pynetworkintel.iot.discovery import MAX_HOSTS, IoTDevice
from pynetworkintel.iot.protocols import ProtocolAnalyzer
from pynetworkintel.iot.vulnerabilities import IoTVulnerabilityAnalyzer


class TestProtocolAnalyzer:
    def test_known_protocols_present(self):
        analyzer = ProtocolAnalyzer()
        for proto in ("MQTT", "CoAP", "Modbus TCP", "S7comm"):
            assert proto in analyzer.protocol_info

    def test_mqtt_default_port(self):
        analyzer = ProtocolAnalyzer()
        assert analyzer.protocol_info["MQTT"]["default_port"] == 1883

    def test_modbus_has_no_encryption(self):
        analyzer = ProtocolAnalyzer()
        assert analyzer.protocol_info["Modbus TCP"]["encryption"] == "None"


class TestIoTVulnerabilityAnalyzer:
    def test_outdated_firmware_flagged(self):
        analyzer = IoTVulnerabilityAnalyzer()
        vulns = analyzer.check_firmware_vulnerabilities("Generic Camera", "1.2.0")
        assert any(v["type"] == "outdated_firmware" for v in vulns)

    def test_recent_firmware_not_flagged_as_outdated(self):
        analyzer = IoTVulnerabilityAnalyzer()
        vulns = analyzer.check_firmware_vulnerabilities("Generic Camera", "3.5.0")
        assert not any(v["type"] == "outdated_firmware" for v in vulns)

    def test_unparseable_firmware_version_returns_empty(self):
        analyzer = IoTVulnerabilityAnalyzer()
        vulns = analyzer.check_firmware_vulnerabilities("Generic Camera", "not-a-version")
        assert vulns == []

    def test_protocol_vulnerabilities_for_unencrypted_device(self):
        analyzer = IoTVulnerabilityAnalyzer()
        device = {"protocols": ["Modbus TCP"], "services": []}
        vulns = analyzer.check_protocol_vulnerabilities(device)
        assert isinstance(vulns, list)


# --------------------------------------------------------------------------
# Broader coverage (2026-12-13). Discovery runs against a fake _probe (plus
# one real loopback socket); MQTT uses a stub paho module. No external I/O.
# --------------------------------------------------------------------------


def _fake_open(open_set):
    return staticmethod(lambda ip, port, timeout: (ip, port) in open_set)


@pytest.fixture
def discovery(monkeypatch):
    def make(open_set):
        monkeypatch.setattr(IoTDeviceDiscovery, "_probe", _fake_open(open_set))
        return IoTDeviceDiscovery(max_workers=4)

    return make


class TestNetworkRangeParsing:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("10.0.0.5", ["10.0.0.5"]),
            (" 10.0.0.5 ", ["10.0.0.5"]),
            ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
            ("10.0.0.9/32", ["10.0.0.9"]),
            ("192.168.1.3-5", ["192.168.1.3", "192.168.1.4", "192.168.1.5"]),
            ("fe80::1", ["fe80::1"]),
            # invalid input used to be returned as if it were an address
            ("not-an-ip", []),
            ("10.0.0.300", []),
            ("192.168.1.9-3", []),
            ("192.168.1.1-999", []),
            ("10.0.0.0/99", []),
        ],
    )
    def test_parse(self, text, expected):
        assert IoTDeviceDiscovery._parse_network_range(text) == expected

    def test_large_range_truncated_with_warning(self, caplog):
        ips = IoTDeviceDiscovery._parse_network_range("10.0.0.0/16")
        assert len(ips) == MAX_HOSTS
        assert "probing only the first" in caplog.text


class TestDiscovery:
    def test_industrial_labels_match_protocol_analyzer(self, discovery):
        """Regression: "S7comm (Siemens)" matched nothing; 44818 is EtherNet/IP."""
        d = discovery({("10.0.0.1", 102), ("10.0.0.1", 44818), ("10.0.0.2", 502)})
        found = d.discover_industrial_controllers("10.0.0.1-2")
        assert [(c.device_id, c.protocols) for c in found] == [
            ("10.0.0.1:102", ["S7comm"]),
            ("10.0.0.1:44818", ["EtherNet/IP"]),
            ("10.0.0.2:502", ["Modbus TCP"]),
        ]
        analyzer = ProtocolAnalyzer()
        assert all(c.protocols[0] in analyzer.protocol_info for c in found)
        assert len(analyzer.detect_weak_authentication(found)) == 3

    def test_iot_devices(self, discovery):
        d = discovery({("10.0.0.7", 1883), ("10.0.0.7", 554)})
        found = d.discover_iot_devices("10.0.0.7")
        assert sorted(dev.services[0] for dev in found) == ["MQTT", "RTSP"]
        assert all(dev.device_type == "iot_device" for dev in found)

    def test_gateway_is_one_device_per_host(self, discovery):
        """Regression: one device per open port, all sharing the same id."""
        d = discovery({("10.0.0.1", 8080), ("10.0.0.1", 8443), ("10.0.0.1", 22), ("10.0.0.2", 22)})
        found = d.discover_gateway_devices("10.0.0.1-2")
        assert len(found) == 1
        gw = found[0]
        assert (gw.device_id, gw.port) == ("10.0.0.1:gateway", 8080)
        assert gw.protocols == ["HTTP", "HTTPS", "SSH"]
        assert gw.metadata["open_ports"] == [8080, 8443, 22]

    def test_inventory_and_summary(self, discovery):
        d = discovery({("10.0.0.1", 502), ("10.0.0.2", 8080)})
        d.discover_industrial_controllers("10.0.0.1")
        d.discover_gateway_devices("10.0.0.2")
        d.devices.append(IoTDevice("x", "iot_device", "10.0.0.3", 1, "Acme", "M", "1.0", "offline"))
        inventory = d.track_firmware_versions()
        assert set(inventory) == {
            "industrial_controller:Unknown",
            "edge_gateway:Unknown",
            "iot_device:Acme",
        }
        summary = d.get_device_summary()
        assert summary["total_devices"] == 3
        assert summary["active_devices"] == 2
        assert summary["by_protocol"] == {"Modbus TCP": 1, "HTTP": 1}

    def test_empty_targets(self, discovery):
        d = discovery(set())
        assert d.discover_iot_devices("garbage") == []
        assert d._open_ports([], [80]) == []

    def test_real_loopback_probe(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            port = server.getsockname()[1]
            assert IoTDeviceDiscovery._probe("127.0.0.1", port, 1.0) is True
        assert IoTDeviceDiscovery._probe("127.0.0.1", port, 0.5) is False

    def test_probe_os_error_is_closed(self, monkeypatch):
        def boom(*a, **k):
            raise OSError("no route")

        monkeypatch.setattr(socket, "socket", boom)
        assert IoTDeviceDiscovery._probe("10.0.0.1", 80, 0.1) is False

    def test_iot_device_defaults_and_dict(self):
        dev = IoTDevice("a", "t", "1.2.3.4", 1, "m", "mo", "1", "active")
        assert dev.to_dict()["protocols"] == [] and dev.tags == {} and dev.metadata == {}


class _FakeClient:
    """Minimal paho Client stand-in: CONNACK and $SYS reply delivered inline."""

    behaviour: ClassVar[dict] = {}

    def __init__(self, *args):
        self.args = args
        self.on_connect = self.on_message = None
        self.calls = []

    def connect(self, ip, port, keepalive):
        self.calls.append(("connect", ip, port))
        if self.behaviour.get("connect_error"):
            raise ConnectionRefusedError("refused")

    def loop_start(self):
        self.calls.append("loop_start")
        rc = self.behaviour.get("rc")
        if rc is not None:
            self.on_connect(self, None, {}, types.SimpleNamespace(value=rc), None)

    def subscribe(self, topic):
        if self.behaviour.get("version"):
            msg = types.SimpleNamespace(payload=self.behaviour["version"].encode())
            self.on_message(self, None, msg)

    def disconnect(self):
        self.calls.append("disconnect")

    def loop_stop(self):
        self.calls.append("loop_stop")
        _FakeClient.last = self


@pytest.fixture
def fake_paho(monkeypatch):
    client_mod = types.ModuleType("paho.mqtt.client")
    client_mod.Client = _FakeClient
    client_mod.CallbackAPIVersion = types.SimpleNamespace(VERSION2="v2")
    paho = types.ModuleType("paho")
    mqtt = types.ModuleType("paho.mqtt")
    paho.mqtt, mqtt.client = mqtt, client_mod
    monkeypatch.setitem(sys.modules, "paho", paho)
    monkeypatch.setitem(sys.modules, "paho.mqtt", mqtt)
    monkeypatch.setitem(sys.modules, "paho.mqtt.client", client_mod)
    return client_mod


class TestMqttProbe:
    def test_anonymous_broker_with_version(self, fake_paho, discovery):
        _FakeClient.behaviour = {"rc": 0, "version": "mosquitto version 2.0.18"}
        d = discovery({("10.0.0.5", 1883)})
        brokers = d.discover_mqtt_brokers("10.0.0.5", timeout=0.2)
        assert brokers == [
            {
                "ip_address": "10.0.0.5",
                "port": 1883,
                "protocol": "MQTT",
                "state": "active",
                "anonymous_access": True,
                "connack_code": 0,
                "broker_version": "mosquitto version 2.0.18",
            }
        ]
        assert _FakeClient.last.args == ("v2",)
        # Regression: loop thread and connection were never torn down.
        assert _FakeClient.last.calls[-2:] == ["disconnect", "loop_stop"]
        assert d.get_device_summary()["mqtt_brokers"] == 1

    def test_auth_required_broker(self, fake_paho):
        _FakeClient.behaviour = {"rc": 5}
        info = IoTDeviceDiscovery._get_mqtt_broker_info("h", 1883, 0.1)
        assert info == {"anonymous_access": False, "connack_code": 5}

    def test_no_connack_and_connect_error(self, fake_paho):
        _FakeClient.behaviour = {}
        assert IoTDeviceDiscovery._get_mqtt_broker_info("h", 1883, 0.05) is None
        assert _FakeClient.last.calls[-1] == "loop_stop"
        _FakeClient.behaviour = {"connect_error": True}
        assert IoTDeviceDiscovery._get_mqtt_broker_info("h", 1883, 0.05) is None

    def test_without_paho(self, monkeypatch, discovery, caplog):
        monkeypatch.setitem(sys.modules, "paho", None)
        monkeypatch.setitem(sys.modules, "paho.mqtt.client", None)
        d = discovery({("10.0.0.5", 1883)})
        assert d.discover_mqtt_brokers("10.0.0.5") == [
            {"ip_address": "10.0.0.5", "port": 1883, "protocol": "MQTT", "state": "active"}
        ]
        assert "pynetworkintel[iot]" in caplog.text
        assert IoTDeviceDiscovery._get_mqtt_broker_info("h", 1) is None


class TestProtocolAnalyzerExtended:
    def test_analyze_known_and_unknown(self):
        a = ProtocolAnalyzer()
        out = a.analyze_protocol_security("EtherNet/IP")
        assert out["secure_port"] == 2221 and out["security_score"] == 25
        assert out["recommendations"]
        assert "error" in a.analyze_protocol_security("Zigbee")

    def test_unencrypted_and_weak_auth_accept_dicts(self):
        a = ProtocolAnalyzer()
        devices = [
            {"device_id": "d1", "ip_address": "1", "protocols": ["HTTP", "CoAP"]},
            {"device_id": "d2", "ip_address": "2", "protocols": ["DNP3"]},
        ]
        unenc = a.detect_unencrypted_protocols(devices)
        assert [(u["device_id"], u["protocol"]) for u in unenc] == [("d1", "HTTP"), ("d2", "DNP3")]
        assert unenc[0]["recommendation"] == "Use encrypted variant: HTTPS (port 443)"
        weak = a.detect_weak_authentication(devices)
        assert [w["protocol"] for w in weak] == ["CoAP", "DNP3"]

    def test_usage_unknown_protocols_not_critical(self):
        """Regression: unknown protocols scored 0 and were counted critical."""
        a = ProtocolAnalyzer()
        out = a.analyze_protocol_usage(
            [
                {"protocols": ["Modbus TCP", "Zigbee"]},
                {"protocols": ["CoAP", "MQTT", "HTTP", "S7comm"]},
            ]
        )
        assert out["security_summary"] == {
            "critical": 1,
            "high": 2,
            "medium": 2,
            "low": 0,
            "unknown": 1,
        }
        assert out["protocol_usage"]["Zigbee"] == 1

    def test_default_credentials_and_variants(self):
        a = ProtocolAnalyzer()
        assert len(a.get_default_credentials("HTTP")) == 3
        assert a.get_default_credentials("CoAP") == []
        assert ProtocolAnalyzer._get_encrypted_variant("Modbus TCP") == "N/A"
        assert ProtocolAnalyzer._get_protocol_recommendations("Zigbee") == []
        assert ProtocolAnalyzer._calculate_protocol_security("Zigbee") == 50


class TestVulnerabilityAnalyzerExtended:
    def test_risk_scale_reaches_critical(self):
        """Regression: max possible score was 15, so every device was "low"."""
        v = IoTVulnerabilityAnalyzer()
        out = v.scan_device_security(
            {"device_id": "plc", "protocols": ["Modbus TCP"], "firmware_version": "3.0.0"}
        )
        assert out["risk_score"] == pytest.approx(98.0)
        assert out["risk_level"] == "critical"

    @pytest.mark.parametrize(
        ("score", "level"), [(95, "critical"), (75, "high"), (45, "medium"), (10, "low")]
    )
    def test_risk_levels(self, score, level):
        assert IoTVulnerabilityAnalyzer._get_risk_level(score) == level

    def test_risk_accumulates_and_caps(self):
        risk = IoTVulnerabilityAnalyzer._calculate_device_risk
        assert risk([]) == 0.0
        assert risk([{"cve_score": 7.0}, {"cve_score": 3.0}]) == 75.0
        assert risk([{"cve_score": 9.8}] * 5) == 100.0
        assert risk([{}]) == 50.0

    def test_labels_from_any_key(self):
        """Regression: MQTT was checked only in protocols, HTTP only in services."""
        v = IoTVulnerabilityAnalyzer()
        broker = {"protocol": "MQTT", "port": 1883, "anonymous_access": True}
        types_ = {x["type"] for x in v.check_protocol_vulnerabilities(broker)}
        assert types_ == {"mqtt_unencrypted", "mqtt_anonymous_access"}
        http_dev = IoTDevice("g", "edge_gateway", "1", 8080, "?", "?", "?", "active", ["HTTP"])
        assert v.check_protocol_vulnerabilities(http_dev)[0]["type"] == "http_unencrypted"
        ics = {"protocols": ["DNP3", "EtherNet/IP"]}
        assert len(v.check_protocol_vulnerabilities(ics)) == 2

    def test_firmware_heuristic_is_labelled_and_configurable(self):
        v = IoTVulnerabilityAnalyzer(min_firmware=(4, 0))
        out = v.check_firmware_vulnerabilities("ESP8266 board", "v3.9.9")
        assert [x["type"] for x in out] == ["outdated_firmware", "weak_ssl"]
        assert out[0]["basis"] == "heuristic" and out[0]["severity"] == "medium"
        assert v.check_firmware_vulnerabilities("Raspberry Pi 4", "4.0.0")[0]["type"] == (
            "default_ssh"
        )

    @pytest.mark.parametrize(
        ("vendor", "count"), [("D-Link", 2), ("TP Link", 1), ("Ubiquiti Inc", 2), ("Acme", 0)]
    )
    def test_default_credentials_vendor_normalisation(self, vendor, count):
        v = IoTVulnerabilityAnalyzer()
        assert len(v.detect_default_credentials({"manufacturer": vendor})) == count

    def test_default_credentials_accepts_iot_device(self):
        dev = IoTDevice("r", "router", "1", 80, "NETGEAR", "x", "1", "active")
        assert IoTVulnerabilityAnalyzer().detect_default_credentials(dev)[0]["password"] == (
            "password"
        )

    def test_fleet(self):
        v = IoTVulnerabilityAnalyzer()
        fleet = v.analyze_device_fleet(
            [
                {"protocols": ["Modbus TCP"]},
                {"protocol": "MQTT", "port": 1883},
                {"model": "esp8266", "firmware_version": "1.0.0"},
                {},
            ]
        )
        assert fleet["risk_distribution"] == {"critical": 1, "high": 2, "medium": 0, "low": 1}
        assert fleet["total_vulnerabilities"] == 4
        assert [p["priority"] for p in fleet["remediation_priority"]] == [1, 2]
        assert len(v._get_recommendations([{"recommendation": str(i)} for i in range(9)])) == 5
