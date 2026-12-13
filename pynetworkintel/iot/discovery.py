"""IoT and edge device discovery."""

import ipaddress
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger(__name__)

#: Upper bound on hosts expanded from one range; larger ranges are truncated
#: with a warning rather than silently.
MAX_HOSTS = 256

#: TCP ports of industrial protocols. Labels match ProtocolAnalyzer's keys so
#: discovered devices can be analysed directly (they used to be
#: "S7comm (Siemens)", which matched nothing, and 44818 was mislabelled
#: EtherCAT, which is a layer-2 protocol with no TCP port).
INDUSTRIAL_PORTS = {
    102: "S7comm",
    502: "Modbus TCP",
    20000: "DNP3",
    44818: "EtherNet/IP",
}

#: TCP ports common on IoT devices. mDNS (5353) used to be probed here, but
#: it is UDP, so a TCP connect could never succeed.
IOT_PORTS = {
    554: "RTSP",
    1883: "MQTT",
    5357: "WSDAPI",
    8883: "MQTT (TLS)",
    8086: "InfluxDB",
    9200: "Elasticsearch",
}

#: Ports whose presence marks an edge gateway's management interface, and
#: other ports recorded on a gateway when open.
GATEWAY_MGMT_PORTS = {8080: "HTTP", 8443: "HTTPS"}
GATEWAY_EXTRA_PORTS = {22: "SSH", 5900: "VNC"}


@dataclass
class IoTDevice:
    device_id: str
    device_type: str
    ip_address: str
    port: int
    manufacturer: str
    model: str
    firmware_version: str
    state: str
    protocols: list[str] = None
    services: list[str] = None
    tags: dict[str, str] = None
    metadata: dict[str, Any] = None

    def __post_init__(self):
        if self.protocols is None:
            self.protocols = []
        if self.services is None:
            self.services = []
        if self.tags is None:
            self.tags = {}
        if self.metadata is None:
            self.metadata = {}

    def to_dict(self):
        return asdict(self)


class IoTDeviceDiscovery:
    """Discover IoT and edge devices."""

    def __init__(self, max_workers: int = 64):
        """Initialize IoT device discovery.

        Args:
            max_workers: Concurrent TCP connect probes. Probing used to be
                sequential with 1 s timeouts, so a /24 across four ports
                could take over 15 minutes.
        """
        self.devices: list[IoTDevice] = []
        self.mqtt_brokers: list[dict[str, Any]] = []
        self.iot_platforms: dict[str, Any] = {}
        self.max_workers = max_workers

    def discover_mqtt_brokers(
        self, network_range: str, port: int = 1883, timeout: float = 2.0
    ) -> list[dict[str, Any]]:
        """Discover MQTT brokers; with ``paho-mqtt`` installed, also probe access.

        Each open port yields ``{"ip_address", "port", "protocol": "MQTT",
        "state": "active"}``. With the ``iot`` extra (paho-mqtt), the broker
        is asked for an anonymous session and the result is added as
        ``anonymous_access`` (and ``broker_version`` when ``$SYS`` exposes it).
        """
        try:
            import paho.mqtt.client  # noqa: F401  (availability probe)

            mqtt_available = True
        except ImportError:
            mqtt_available = False
            logger.warning(
                'paho-mqtt not installed; install "pynetworkintel[iot]" to probe broker access'
            )

        brokers = []
        for ip, _ in self._open_ports(self._parse_network_range(network_range), [port], timeout):
            broker_info: dict[str, Any] = {
                "ip_address": ip,
                "port": port,
                "protocol": "MQTT",
                "state": "active",
            }
            if mqtt_available:
                info = self._get_mqtt_broker_info(ip, port, timeout)
                if info:
                    broker_info.update(info)
            brokers.append(broker_info)
            self.mqtt_brokers.append(broker_info)
        return brokers

    def discover_industrial_controllers(self, network_range: str) -> list[IoTDevice]:
        """Discover industrial controllers (PLCs, drives, etc.)."""
        controllers = [
            IoTDevice(
                device_id=f"{ip}:{port}",
                device_type="industrial_controller",
                ip_address=ip,
                port=port,
                manufacturer="Unknown",
                model="Unknown",
                firmware_version="Unknown",
                state="active",
                protocols=[INDUSTRIAL_PORTS[port]],
            )
            for ip, port in self._open_ports(
                self._parse_network_range(network_range), list(INDUSTRIAL_PORTS)
            )
        ]
        self.devices.extend(controllers)
        return controllers

    def discover_iot_devices(self, network_range: str) -> list[IoTDevice]:
        """Discover common IoT devices."""
        devices = [
            IoTDevice(
                device_id=f"{ip}:{port}",
                device_type="iot_device",
                ip_address=ip,
                port=port,
                manufacturer="Unknown",
                model="Unknown",
                firmware_version="Unknown",
                state="active",
                services=[IOT_PORTS[port]],
            )
            for ip, port in self._open_ports(
                self._parse_network_range(network_range), list(IOT_PORTS)
            )
        ]
        self.devices.extend(devices)
        return devices

    def discover_gateway_devices(self, network_range: str) -> list[IoTDevice]:
        """Discover edge gateways: hosts with an HTTP(S) management port open.

        One device per host, listing every open gateway-related port (it used
        to emit one device per port, all with the same ``device_id``, and
        probed SSH/VNC without ever counting them).
        """
        all_ports = {**GATEWAY_MGMT_PORTS, **GATEWAY_EXTRA_PORTS}
        open_by_ip: dict[str, list[int]] = {}
        for ip, port in self._open_ports(self._parse_network_range(network_range), list(all_ports)):
            open_by_ip.setdefault(ip, []).append(port)

        gateways = []
        for ip, ports in open_by_ip.items():
            mgmt = sorted(p for p in ports if p in GATEWAY_MGMT_PORTS)
            if not mgmt:
                continue
            ordered = mgmt + sorted(p for p in ports if p not in GATEWAY_MGMT_PORTS)
            device = IoTDevice(
                device_id=f"{ip}:gateway",
                device_type="edge_gateway",
                ip_address=ip,
                port=mgmt[0],
                manufacturer="Unknown",
                model="Unknown",
                firmware_version="Unknown",
                state="active",
                protocols=[all_ports[p] for p in ordered],
                metadata={"open_ports": ordered},
            )
            gateways.append(device)
            self.devices.append(device)
        return gateways

    def track_firmware_versions(self) -> dict[str, list[str]]:
        """Track firmware versions of discovered devices."""
        firmware_inventory = {}

        for device in self.devices:
            key = f"{device.device_type}:{device.manufacturer}"
            if key not in firmware_inventory:
                firmware_inventory[key] = []

            firmware_inventory[key].append(
                {
                    "device": device.device_id,
                    "version": device.firmware_version,
                    "state": device.state,
                }
            )

        return firmware_inventory

    def get_device_summary(self) -> dict[str, Any]:
        """Get summary of discovered IoT devices."""
        by_type = {}
        by_protocol = {}
        active_devices = 0

        for device in self.devices:
            by_type[device.device_type] = by_type.get(device.device_type, 0) + 1

            for protocol in device.protocols:
                by_protocol[protocol] = by_protocol.get(protocol, 0) + 1

            if device.state == "active":
                active_devices += 1

        return {
            "total_devices": len(self.devices),
            "active_devices": active_devices,
            "mqtt_brokers": len(self.mqtt_brokers),
            "by_type": by_type,
            "by_protocol": by_protocol,
        }

    @staticmethod
    def _parse_network_range(network_range: str) -> list[str]:
        """Expand a single IP, CIDR (``10.0.0.0/24``) or last-octet range
        (``192.168.1.1-10``) into host addresses, at most ``MAX_HOSTS``.

        Invalid input returns ``[]`` (it used to be passed through as if it
        were an address). Truncation is logged.
        """
        text = network_range.strip()
        try:
            if "/" in text:
                network = ipaddress.ip_network(text, strict=False)
                ips = [str(ip) for ip in network.hosts()] or [str(network.network_address)]
            elif "-" in text:
                prefix, _, range_part = text.rpartition(".")
                start, end = (int(x) for x in range_part.split("-", 1))
                if not (0 <= start <= end <= 255):
                    raise ValueError(f"bad octet range {range_part}")
                ips = [str(ipaddress.IPv4Address(f"{prefix}.{i}")) for i in range(start, end + 1)]
            else:
                ips = [str(ipaddress.ip_address(text))]
        except ValueError as exc:
            logger.warning("Ignoring invalid network range %r: %s", network_range, exc)
            return []

        if len(ips) > MAX_HOSTS:
            logger.warning(
                "%s has %d hosts; probing only the first %d", network_range, len(ips), MAX_HOSTS
            )
            ips = ips[:MAX_HOSTS]
        return ips

    @staticmethod
    def _probe(ip: str, port: int, timeout: float) -> bool:
        """True if a TCP connect to ``ip:port`` succeeds within ``timeout``."""
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                return sock.connect_ex((ip, port)) == 0
        except OSError as exc:
            logger.debug("Probe %s:%s failed: %s", ip, port, exc)
            return False

    def _open_ports(
        self, ips: list[str], ports: list[int], timeout: float = 1.0
    ) -> list[tuple[str, int]]:
        """Probe every (ip, port) concurrently; return the open ones in input order."""
        targets = [(ip, port) for ip in ips for port in ports]
        if not targets:
            return []
        workers = max(1, min(self.max_workers, len(targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda t: self._probe(t[0], t[1], timeout), targets))
        return [t for t, is_open in zip(targets, results, strict=True) if is_open]

    @staticmethod
    def _get_mqtt_broker_info(ip: str, port: int, timeout: float = 2.0) -> dict[str, Any] | None:
        """Ask the broker for an anonymous session and read ``$SYS`` version.

        Returns ``{"anonymous_access": bool, "connack_code": int}`` plus
        ``broker_version`` when the broker publishes it, or ``None`` when no
        CONNACK arrives in time. Always disconnects and stops the network
        loop (the previous version started a loop thread, never stopped it,
        and always returned ``None``).
        """
        try:
            import paho.mqtt.client as mqtt_client
        except ImportError:
            return None

        state: dict[str, Any] = {"rc": None, "version": None}
        connected = threading.Event()
        got_version = threading.Event()

        def on_connect(client, userdata, flags, reason_code, properties=None):
            state["rc"] = int(getattr(reason_code, "value", reason_code))
            connected.set()
            if state["rc"] == 0:
                client.subscribe("$SYS/broker/version")

        def on_message(client, userdata, msg):
            state["version"] = msg.payload.decode("utf-8", "replace")
            got_version.set()

        version2 = getattr(mqtt_client, "CallbackAPIVersion", None)
        client = mqtt_client.Client(version2.VERSION2) if version2 else mqtt_client.Client()
        client.on_connect = on_connect
        client.on_message = on_message
        try:
            client.connect(ip, port, keepalive=max(5, int(timeout) + 1))
            client.loop_start()
            if not connected.wait(timeout):
                return None
            if state["rc"] == 0:
                got_version.wait(timeout)
        except Exception as exc:
            logger.debug("MQTT probe of %s:%s failed: %s", ip, port, exc)
            return None
        finally:
            try:
                client.disconnect()
            finally:
                client.loop_stop()

        info: dict[str, Any] = {"anonymous_access": state["rc"] == 0, "connack_code": state["rc"]}
        if state["version"]:
            info["broker_version"] = state["version"]
        return info
