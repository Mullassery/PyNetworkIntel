"""IoT/OT device discovery, protocol analysis, and vulnerability checks.

Real, working code and squarely core - "everything connected to your
network" explicitly includes IoT/industrial devices, and this module uses
plain sockets to probe for them (MQTT broker details need the `iot` extra,
paho-mqtt). tests/test_iot.py covers discovery with patched sockets plus
the protocol and vulnerability logic; real devices are not probed in CI.
"""

from .discovery import IoTDeviceDiscovery
from .protocols import ProtocolAnalyzer
from .vulnerabilities import IoTVulnerabilityAnalyzer

__all__ = [
    "IoTDeviceDiscovery",
    "IoTVulnerabilityAnalyzer",
    "ProtocolAnalyzer",
]
