"""IoT device vulnerability analysis."""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)


def _labels(device: dict[str, Any]) -> set[str]:
    """Every protocol/service label on a device, whatever key carries it.

    Discovery puts industrial protocols in ``protocols``, IoT services in
    ``services``, and MQTT brokers in a singular ``protocol``; the checks
    used to look in only one of them each.
    """
    labels = set(device.get("protocols") or []) | set(device.get("services") or [])
    if device.get("protocol"):
        labels.add(device["protocol"])
    return labels


class IoTVulnerabilityAnalyzer:
    """Analyze IoT devices for known vulnerabilities."""

    def __init__(self, min_firmware: tuple[int, int] = (2, 5)):
        """Initialize IoT vulnerability analyzer.

        Args:
            min_firmware: ``(major, minor)`` below which firmware is reported
                as outdated. This is a generic heuristic, not a vendor
                advisory match; findings carry ``"basis": "heuristic"``.
        """
        self.min_firmware = min_firmware
        self.known_vuln_patterns = {
            "firmware_outdated": {
                "pattern": r"v?(\d+)\.(\d+)\.(\d+)",
                "threshold_years": 2,
            },
            "default_credentials": {
                "patterns": ["admin:admin", "root:root", "guest:guest"],
            },
            "hardcoded_secrets": {
                "patterns": [r"api[_-]?key", r"secret[_-]?key", r"password"],
            },
        }

    def check_firmware_vulnerabilities(
        self, device_model: str, firmware_version: str
    ) -> list[dict[str, Any]]:
        """Check for known firmware vulnerabilities."""
        vulnerabilities = []

        # Parse firmware version
        version_match = re.search(r"v?(\d+)\.(\d+)\.(\d+)", firmware_version)
        if not version_match:
            return vulnerabilities

        major, minor, _patch = map(int, version_match.groups())

        if (major, minor) < tuple(self.min_firmware):
            vulnerabilities.append(
                {
                    "type": "outdated_firmware",
                    "severity": "medium",
                    "basis": "heuristic",
                    "description": (
                        f"Firmware {firmware_version} is below "
                        f"{self.min_firmware[0]}.{self.min_firmware[1]}; check the vendor's "
                        "advisories (generic version heuristic, not a CVE match)"
                    ),
                    "recommendation": "Update to latest firmware version",
                    "cve_score": 5.0,
                }
            )

        # Model-specific vulnerabilities
        model_vulns = self._get_model_vulnerabilities(device_model)
        vulnerabilities.extend(model_vulns)

        return vulnerabilities

    def check_protocol_vulnerabilities(self, device: Any) -> list[dict[str, Any]]:
        """Check for protocol-based vulnerabilities (dict or IoTDevice)."""
        if hasattr(device, "to_dict"):
            device = device.to_dict()
        vulnerabilities = []
        labels = _labels(device)

        if "MQTT" in labels:
            vulnerabilities.extend(self._check_mqtt_vulnerabilities(device))

        if "HTTP" in labels:
            vulnerabilities.extend(self._check_http_vulnerabilities(device))

        vulnerabilities.extend(
            {
                "type": "no_authentication",
                "severity": "critical",
                "description": f"{protocol} accepts unauthenticated control commands by default",
                "recommendation": "Restrict network access via firewall",
                "cve_score": 9.1,
            }
            for protocol in ("DNP3", "EtherNet/IP")
            if protocol in labels
        )

        if "Modbus TCP" in labels:
            vulnerabilities.append(
                {
                    "type": "no_authentication",
                    "severity": "critical",
                    "description": "Modbus TCP has no authentication mechanism",
                    "recommendation": "Restrict network access via firewall",
                    "cve_score": 9.8,
                }
            )

        return vulnerabilities

    def scan_device_security(self, device: Any) -> dict[str, Any]:
        """Perform comprehensive security scan on device (dict or IoTDevice)."""
        if hasattr(device, "to_dict"):
            device = device.to_dict()
        firmware_vulns = self.check_firmware_vulnerabilities(
            device.get("model", "Unknown"), device.get("firmware_version", "Unknown")
        )
        protocol_vulns = self.check_protocol_vulnerabilities(device)

        all_vulns = firmware_vulns + protocol_vulns

        # Calculate risk score
        risk_score = self._calculate_device_risk(all_vulns)

        return {
            "device_id": device.get("device_id"),
            "device_type": device.get("device_type"),
            "vulnerabilities_found": len(all_vulns),
            "risk_score": risk_score,
            "risk_level": self._get_risk_level(risk_score),
            "vulnerabilities": all_vulns,
            "recommendations": self._get_recommendations(all_vulns),
        }

    def detect_default_credentials(self, device: dict[str, Any]) -> list[dict[str, Any]]:
        """Check for default credentials in device configuration."""
        issues = []

        # Check based on device type and manufacturer
        if hasattr(device, "to_dict"):
            device = device.to_dict()
        manufacturer = (device.get("manufacturer") or "").lower()
        device_type = (device.get("device_type") or "").lower()

        default_creds = self._get_default_creds_for_device(manufacturer, device_type)

        issues.extend(
            {
                "type": "default_credentials",
                "severity": "critical",
                "username": cred_set.get("username"),
                "password": cred_set.get("password"),
                "description": "Device likely has default credentials",
                "recommendation": "Change default credentials immediately",
                "cve_score": 9.1,
            }
            for cred_set in default_creds
        )

        return issues

    def analyze_device_fleet(self, devices: list[dict[str, Any]]) -> dict[str, Any]:
        """Analyze security across IoT device fleet."""
        all_vulns = []
        risk_distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for device in devices:
            scan_result = self.scan_device_security(device)
            all_vulns.extend(scan_result["vulnerabilities"])

            risk_level = scan_result.get("risk_level", "low")
            risk_distribution[risk_level] += 1

        # Identify common vulnerability patterns
        vuln_types = {}
        for vuln in all_vulns:
            vuln_type = vuln.get("type", "unknown")
            vuln_types[vuln_type] = vuln_types.get(vuln_type, 0) + 1

        return {
            "total_devices": len(devices),
            "total_vulnerabilities": len(all_vulns),
            "risk_distribution": risk_distribution,
            "most_common_issues": sorted(vuln_types.items(), key=lambda x: x[1], reverse=True)[:5],
            "remediation_priority": self._get_remediation_priority(all_vulns),
        }

    @staticmethod
    def _get_model_vulnerabilities(model: str) -> list[dict[str, Any]]:
        """Get known vulnerabilities for device model."""
        model_lower = model.lower()

        # Example known vulnerabilities
        known_vulns = {
            "esp8266": [
                {
                    "type": "weak_ssl",
                    "severity": "high",
                    "description": "ESP8266 has limited SSL/TLS support",
                    "recommendation": "Implement application-level encryption",
                    "cve_score": 7.5,
                }
            ],
            "raspberry pi": [
                {
                    "type": "default_ssh",
                    "severity": "high",
                    "description": "Default SSH credentials may be present",
                    "recommendation": "Change default pi/raspberry credentials",
                    "cve_score": 7.9,
                }
            ],
        }

        for key, vulns in known_vulns.items():
            if key in model_lower:
                return vulns

        return []

    @staticmethod
    def _check_mqtt_vulnerabilities(device: dict[str, Any]) -> list[dict[str, Any]]:
        """Check MQTT-specific vulnerabilities."""
        vulns = []

        if device.get("port") == 1883:  # Unencrypted MQTT
            vulns.append(
                {
                    "type": "mqtt_unencrypted",
                    "severity": "high",
                    "description": "MQTT running on port 1883 without TLS",
                    "recommendation": "Use port 8883 with TLS encryption",
                    "cve_score": 7.2,
                }
            )

        if device.get("anonymous_access"):
            vulns.append(
                {
                    "type": "mqtt_anonymous_access",
                    "severity": "critical",
                    "description": "MQTT broker accepts anonymous connections",
                    "recommendation": "Require authentication (allow_anonymous false)",
                    "cve_score": 9.1,
                }
            )

        return vulns

    @staticmethod
    def _check_http_vulnerabilities(device: dict[str, Any]) -> list[dict[str, Any]]:
        """Check HTTP-specific vulnerabilities."""
        vulns = []

        if device.get("port") in (80, 8080):  # Unencrypted HTTP
            vulns.append(
                {
                    "type": "http_unencrypted",
                    "severity": "high",
                    "description": f"HTTP running on port {device.get('port')} without HTTPS",
                    "recommendation": "Use port 443 with HTTPS",
                    "cve_score": 7.1,
                }
            )

        return vulns

    @staticmethod
    def _calculate_device_risk(vulnerabilities: list[dict[str, Any]]) -> float:
        """Device risk on a 0-100 scale: the worst finding's CVSS x 10, plus
        5 for each further finding, capped at 100.

        Previously this averaged CVSS (0-10) x a severity multiplier, so it
        could never exceed 15 while the risk levels start at 30: every
        device, even unauthenticated Modbus (CVSS 9.8), was "low".
        """
        if not vulnerabilities:
            return 0.0
        worst = max(float(v.get("cve_score") or 5.0) for v in vulnerabilities)
        return min(worst * 10 + 5 * (len(vulnerabilities) - 1), 100.0)

    @staticmethod
    def _get_risk_level(risk_score: float) -> str:
        """Risk level using CVSS v3 bands scaled to 0-100."""
        if risk_score >= 90:
            return "critical"
        elif risk_score >= 70:
            return "high"
        elif risk_score >= 40:
            return "medium"
        else:
            return "low"

    @staticmethod
    def _get_recommendations(vulnerabilities: list[dict[str, Any]]) -> list[str]:
        """Get recommendations from vulnerabilities."""
        recommendations = []

        for vuln in vulnerabilities:
            if vuln.get("recommendation") and vuln["recommendation"] not in recommendations:
                recommendations.append(vuln["recommendation"])

        return recommendations[:5]  # Return top 5 recommendations

    @staticmethod
    def _get_remediation_priority(vulnerabilities: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Get prioritized list of remediations."""
        critical_vulns = [v for v in vulnerabilities if v.get("severity") == "critical"]
        high_vulns = [v for v in vulnerabilities if v.get("severity") == "high"]

        priority = []

        if critical_vulns:
            priority.append(
                {
                    "priority": 1,
                    "count": len(critical_vulns),
                    "action": "Address critical vulnerabilities immediately",
                }
            )

        if high_vulns:
            priority.append(
                {
                    "priority": 2,
                    "count": len(high_vulns),
                    "action": "Address high-severity vulnerabilities",
                }
            )

        return priority

    @staticmethod
    def _get_default_creds_for_device(manufacturer: str, device_type: str) -> list[dict[str, str]]:
        """Get default credentials for device type."""
        defaults = {
            "ubiquiti": [
                {"username": "ubnt", "password": "ubnt"},
                {"username": "admin", "password": "admin"},
            ],
            "tp-link": [
                {"username": "admin", "password": "admin"},
            ],
            "dlink": [
                {"username": "admin", "password": "admin"},
                {"username": "admin", "password": ""},
            ],
            "netgear": [
                {"username": "admin", "password": "password"},
            ],
        }

        # "D-Link", "TP Link", "tp-link" all normalise to the same key.
        vendor = re.sub(r"[^a-z0-9]", "", manufacturer.lower())
        for key, creds in defaults.items():
            if re.sub(r"[^a-z0-9]", "", key) in vendor:
                return creds

        return []
