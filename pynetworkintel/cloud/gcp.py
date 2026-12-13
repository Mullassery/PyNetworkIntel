"""Google Cloud Platform discovery and inventory management."""

import logging
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class GCPResource:
    resource_id: str
    resource_type: str
    region: str
    name: str
    state: str
    public_ip: str | None = None
    private_ip: str | None = None
    tags: dict[str, str] = None
    metadata: dict[str, Any] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = {}
        if self.metadata is None:
            self.metadata = {}

    def to_dict(self):
        return asdict(self)


_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
_SQLADMIN_URL = "https://sqladmin.googleapis.com/v1/projects/{project}/instances"


class GCPDiscovery:
    """Discover and enumerate Google Cloud Platform resources.

    Needs ``google-cloud-compute`` and ``google-cloud-storage`` (the
    ``cloud`` extra). Cloud SQL is read from the Cloud SQL Admin REST API
    with ``google-auth``, because no supported ``google.cloud.sql_v1``
    package exists: importing it made the whole class report "not
    installed" even with the extra installed.
    """

    def __init__(
        self,
        project_id: str,
        credentials_path: str | None = None,
        *,
        credentials: Any = None,
    ):
        """
        Initialize GCP discovery client.

        Args:
            project_id: GCP project ID
            credentials_path: service-account JSON file. Loaded directly; the
                process environment is not modified (it used to set
                GOOGLE_APPLICATION_CREDENTIALS for the whole process).
            credentials: a ready ``google.auth`` credentials object.
        """
        self.project_id = project_id
        self.credentials_path = credentials_path
        self._credentials = credentials
        self.resources: list[GCPResource] = []
        self._resource_index: dict[tuple[str, str], int] = {}

        try:
            import google.auth
            from google.cloud import compute_v1, storage

            self.google_auth = google.auth
            self.compute_v1 = compute_v1
            self.storage = storage
        except ImportError:
            logger.warning(
                'Google Cloud libraries not installed. Install with: pip install "pynetworkintel[cloud]"'
            )

    def _get_credentials(self):
        """Credentials from ``credentials``, ``credentials_path``, or ADC."""
        if self._credentials is not None:
            return self._credentials
        if not hasattr(self, "google_auth"):
            return None
        try:
            if self.credentials_path:
                from google.oauth2 import service_account

                self._credentials = service_account.Credentials.from_service_account_file(
                    self.credentials_path, scopes=_SCOPES
                )
            else:
                self._credentials, _ = self.google_auth.default(scopes=_SCOPES)
        except Exception as e:
            logger.error(f"Failed to get GCP credentials: {e}")
            return None
        return self._credentials

    def _remember(self, resource: GCPResource) -> None:
        key = (resource.resource_type, resource.resource_id)
        position = self._resource_index.get(key)
        if position is None:
            self._resource_index[key] = len(self.resources)
            self.resources.append(resource)
        else:
            self.resources[position] = resource

    def discover_compute_instances(self) -> list[GCPResource]:
        """Discover Google Compute Engine instances in every zone."""
        if not hasattr(self, "compute_v1"):
            return []

        instances = []
        try:
            credentials = self._get_credentials()
            if not credentials:
                return []

            client = self.compute_v1.InstancesClient(credentials=credentials)
            request = self.compute_v1.AggregatedListInstancesRequest(project=self.project_id)

            for zone, scoped in client.aggregated_list(request=request):
                zone_name = zone.split("/")[-1]
                for instance in scoped.instances or []:
                    public_ip = private_ip = None
                    if instance.network_interfaces:
                        nic = instance.network_interfaces[0]
                        # Proto field names are network_i_p / nat_i_p; the
                        # code read network_ip, which raised for every VM.
                        private_ip = nic.network_i_p or None
                        if nic.access_configs:
                            public_ip = nic.access_configs[0].nat_i_p or None

                    resource = GCPResource(
                        resource_id=str(instance.id),
                        resource_type="compute",
                        region=zone_name,
                        name=instance.name,
                        state=instance.status,
                        public_ip=public_ip,
                        private_ip=private_ip,
                        tags=dict(instance.labels or {}),
                        metadata={
                            "machine_type": (
                                instance.machine_type.split("/")[-1]
                                if instance.machine_type
                                else None
                            ),
                            "boot_disk": (
                                instance.disks[0].source.split("/")[-1] if instance.disks else None
                            ),
                            "creation_timestamp": str(instance.creation_timestamp),
                            "network": (
                                instance.network_interfaces[0].network.split("/")[-1]
                                if instance.network_interfaces
                                else None
                            ),
                        },
                    )
                    instances.append(resource)
                    self._remember(resource)
        except Exception as e:
            logger.error(f"Failed to discover GCP compute instances: {e}")

        return instances

    def discover_cloud_sql_instances(self) -> list[GCPResource]:
        """Discover Cloud SQL instances via the Cloud SQL Admin REST API."""
        if not hasattr(self, "google_auth"):
            return []

        databases = []
        try:
            credentials = self._get_credentials()
            if not credentials:
                return []

            from google.auth.transport.requests import AuthorizedSession

            http = AuthorizedSession(credentials)
            url = _SQLADMIN_URL.format(project=self.project_id)
            params: dict[str, str] = {}
            while True:
                response = http.get(url, params=params, timeout=30)
                response.raise_for_status()
                body = response.json()
                for instance in body.get("items", []):
                    addresses = instance.get("ipAddresses") or []
                    by_type = {a.get("type"): a.get("ipAddress") for a in addresses}
                    resource = GCPResource(
                        resource_id=instance["name"],
                        resource_type="cloudsql",
                        region=instance.get("region"),
                        name=instance["name"],
                        state=instance.get("state", "unknown"),
                        public_ip=by_type.get("PRIMARY"),
                        private_ip=by_type.get("PRIVATE"),
                        metadata={
                            "database_version": instance.get("databaseVersion"),
                            "tier": (instance.get("settings") or {}).get("tier"),
                            "ip_addresses": [a.get("ipAddress") for a in addresses],
                        },
                    )
                    databases.append(resource)
                    self._remember(resource)
                token = body.get("nextPageToken")
                if not token:
                    break
                params = {"pageToken": token}
        except Exception as e:
            logger.error(f"Failed to discover Cloud SQL instances: {e}")

        return databases

    def discover_cloud_storage_buckets(self) -> list[GCPResource]:
        """Discover Google Cloud Storage buckets."""
        if not hasattr(self, "storage"):
            return []

        buckets = []
        try:
            credentials = self._get_credentials()
            if not credentials:
                return []

            client = self.storage.Client(project=self.project_id, credentials=credentials)

            for bucket in client.list_buckets():
                resource = GCPResource(
                    resource_id=bucket.name,
                    resource_type="storage",
                    region=bucket.location,
                    name=bucket.name,
                    state="active",
                    tags=dict(bucket.labels or {}),
                    metadata={
                        "creation_time": str(bucket.time_created),
                        "storage_class": bucket.storage_class,
                        "versioning_enabled": bucket.versioning_enabled,
                    },
                )
                buckets.append(resource)
                self._remember(resource)
        except Exception as e:
            logger.error(f"Failed to discover Cloud Storage buckets: {e}")

        return buckets

    def discover_firewall_rules(self) -> list[dict[str, Any]]:
        """Discover VPC firewall rules."""
        if not hasattr(self, "compute_v1"):
            return []

        rules = []
        try:
            credentials = self._get_credentials()
            if not credentials:
                return []

            client = self.compute_v1.FirewallsClient(credentials=credentials)
            request = self.compute_v1.ListFirewallsRequest(project=self.project_id)

            # The proto field is I_p_protocol; i_p_protocol raised for every rule.
            rules.extend(
                {
                    "name": firewall.name,
                    "network": (firewall.network or "").split("/")[-1] or None,
                    "direction": firewall.direction,
                    "priority": firewall.priority,
                    "disabled": bool(firewall.disabled),
                    "source_ranges": list(firewall.source_ranges or []),
                    "destination_ranges": list(firewall.destination_ranges or []),
                    "allowed": [
                        {"protocol": rule.I_p_protocol, "ports": list(rule.ports or [])}
                        for rule in (firewall.allowed or [])
                    ],
                    "denied": [
                        {"protocol": rule.I_p_protocol, "ports": list(rule.ports or [])}
                        for rule in (firewall.denied or [])
                    ],
                }
                for firewall in client.list(request=request)
            )
        except Exception as e:
            logger.error(f"Failed to discover firewall rules: {e}")

        return rules

    def discover_networks(self) -> list[dict[str, Any]]:
        """Discover VPC networks."""
        if not hasattr(self, "compute_v1"):
            return []

        networks = []
        try:
            credentials = self._get_credentials()
            if not credentials:
                return []

            client = self.compute_v1.NetworksClient(credentials=credentials)
            request = self.compute_v1.ListNetworksRequest(project=self.project_id)

            # The proto field is I_pv4_range (legacy networks only);
            # ipv4_range raised for every network.
            networks.extend(
                {
                    "name": network.name,
                    "auto_create_subnetworks": network.auto_create_subnetworks,
                    "ipv4_range": network.I_pv4_range or None,
                    "subnetworks": [s.split("/")[-1] for s in (network.subnetworks or [])],
                }
                for network in client.list(request=request)
            )
        except Exception as e:
            logger.error(f"Failed to discover networks: {e}")

        return networks

    def discover_all(self) -> dict[str, list]:
        """Discover all GCP resources."""
        return {
            "compute_instances": self.discover_compute_instances(),
            "cloud_sql": self.discover_cloud_sql_instances(),
            "storage_buckets": self.discover_cloud_storage_buckets(),
            "firewall_rules": self.discover_firewall_rules(),
            "networks": self.discover_networks(),
        }

    def get_resources_summary(self) -> dict[str, Any]:
        """Get summary of discovered resources."""
        by_type: dict[str, int] = {}
        by_region: dict[str, int] = {}

        for resource in self.resources:
            by_type[resource.resource_type] = by_type.get(resource.resource_type, 0) + 1
            by_region[resource.region] = by_region.get(resource.region, 0) + 1

        return {
            "total_resources": len(self.resources),
            "by_type": by_type,
            "by_region": by_region,
        }
