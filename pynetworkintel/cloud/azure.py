"""Azure cloud platform discovery and inventory management."""

import logging
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class AzureResource:
    resource_id: str
    resource_type: str
    region: str
    name: str
    resource_group: str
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


class AzureDiscovery:
    """Discover and enumerate Azure resources."""

    def __init__(
        self,
        subscription_id: str,
        client_id: str | None = None,
        client_secret: str | None = None,
        tenant_id: str | None = None,
        *,
        credential: Any = None,
    ):
        """
        Initialize Azure discovery client.

        Args:
            subscription_id: Azure subscription ID
            client_id / client_secret / tenant_id: a service principal. When
                any is omitted, ``DefaultAzureCredential`` is used (Azure CLI
                login, managed identity, environment variables...).
            credential: a ready ``azure.identity`` credential to use as-is.
        """
        self.subscription_id = subscription_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.tenant_id = tenant_id
        self._credential = credential
        self.resources: list[AzureResource] = []
        self._resource_index: dict[tuple[str, str], int] = {}

        try:
            from azure.identity import ClientSecretCredential, DefaultAzureCredential
            from azure.mgmt.compute import ComputeManagementClient
            from azure.mgmt.network import NetworkManagementClient
            from azure.mgmt.rdbms.postgresql_flexibleservers import PostgreSQLManagementClient
            from azure.mgmt.resource import ResourceManagementClient
            from azure.mgmt.storage import StorageManagementClient

            self.ClientSecretCredential = ClientSecretCredential
            self.DefaultAzureCredential = DefaultAzureCredential
            self.ComputeManagementClient = ComputeManagementClient
            self.PostgreSQLManagementClient = PostgreSQLManagementClient
            self.ResourceManagementClient = ResourceManagementClient
            self.StorageManagementClient = StorageManagementClient
            self.NetworkManagementClient = NetworkManagementClient
        except ImportError:
            logger.warning(
                'Azure SDK not installed. Install with: pip install "pynetworkintel[cloud]"'
            )

    def _get_credential(self):
        """The given credential, a service principal, or DefaultAzureCredential."""
        if self._credential is not None:
            return self._credential
        if not hasattr(self, "ClientSecretCredential"):
            return None
        if self.client_id and self.client_secret and self.tenant_id:
            self._credential = self.ClientSecretCredential(
                client_id=self.client_id, client_secret=self.client_secret, tenant_id=self.tenant_id
            )
        else:
            self._credential = self.DefaultAzureCredential()
        return self._credential

    def _remember(self, resource: AzureResource) -> None:
        key = (resource.resource_type, resource.resource_id.lower())
        position = self._resource_index.get(key)
        if position is None:
            self._resource_index[key] = len(self.resources)
            self.resources.append(resource)
        else:
            self.resources[position] = resource

    def discover_virtual_machines(self) -> list[AzureResource]:
        """Discover Azure virtual machines."""
        if not hasattr(self, "ComputeManagementClient"):
            return []

        vms = []
        try:
            credential = self._get_credential()
            if not credential:
                return []

            compute_client = self.ComputeManagementClient(credential, self.subscription_id)

            for vm in compute_client.virtual_machines.list_all():
                resource = AzureResource(
                    resource_id=vm.id,
                    resource_type="vm",
                    region=vm.location,
                    name=vm.name,
                    resource_group=self._extract_resource_group(vm.id),
                    # Provisioning state; the power state needs a per-VM
                    # instance-view call. This used to be hardcoded "active".
                    state=(vm.provisioning_state or "unknown").lower(),
                    tags=vm.tags or {},
                    metadata={
                        "vm_id": vm.vm_id,
                        "os_type": (
                            vm.storage_profile.os_disk.os_type if vm.storage_profile else None
                        ),
                    },
                )
                vms.append(resource)
                self._remember(resource)
        except Exception as e:
            logger.error(f"Failed to discover Azure VMs: {e}")

        return vms

    def discover_databases(self) -> list[AzureResource]:
        """Discover Azure databases (PostgreSQL, MySQL, SQL Server)."""
        databases = []
        try:
            credential = self._get_credential()
            if not credential:
                return []

            # PostgreSQL
            if hasattr(self, "PostgreSQLManagementClient"):
                try:
                    pg_client = self.PostgreSQLManagementClient(credential, self.subscription_id)
                    for server in pg_client.servers.list():
                        resource = AzureResource(
                            resource_id=server.id,
                            resource_type="postgresql",
                            region=server.location,
                            name=server.name,
                            resource_group=self._extract_resource_group(server.id),
                            state=str(server.state or "unknown").lower(),
                            tags=server.tags or {},
                            metadata={
                                "version": server.version,
                                "admin_username": server.administrator_login,
                                "fqdn": server.fully_qualified_domain_name,
                                "sku": str(server.sku),
                            },
                        )
                        databases.append(resource)
                        self._remember(resource)
                except Exception as e:
                    logger.error(f"Failed to discover PostgreSQL servers: {e}")
        except Exception as e:
            logger.error(f"Failed to discover Azure databases: {e}")

        return databases

    def discover_storage_accounts(self) -> list[AzureResource]:
        """Discover Azure storage accounts."""
        if not hasattr(self, "StorageManagementClient"):
            return []

        storage = []
        try:
            credential = self._get_credential()
            if not credential:
                return []

            storage_client = self.StorageManagementClient(credential, self.subscription_id)

            for account in storage_client.storage_accounts.list():
                resource = AzureResource(
                    resource_id=account.id,
                    resource_type="storage",
                    region=account.location,
                    name=account.name,
                    resource_group=self._extract_resource_group(account.id),
                    state=str(account.provisioning_state or "unknown").lower(),
                    tags=account.tags or {},
                    metadata={
                        "kind": account.kind,
                        "sku": str(account.sku),
                        "access_tier": account.access_tier,
                        "allow_blob_public_access": account.allow_blob_public_access,
                        "https_only": account.enable_https_traffic_only,
                        "minimum_tls_version": account.minimum_tls_version,
                    },
                )
                storage.append(resource)
                self._remember(resource)
        except Exception as e:
            logger.error(f"Failed to discover storage accounts: {e}")

        return storage

    def discover_resource_groups(self) -> list[dict[str, Any]]:
        """Discover resource groups."""
        if not hasattr(self, "ResourceManagementClient"):
            return []

        groups = []
        try:
            credential = self._get_credential()
            if not credential:
                return []

            resource_client = self.ResourceManagementClient(credential, self.subscription_id)

            groups.extend(
                {
                    "name": group.name,
                    "location": group.location,
                    "tags": group.tags or {},
                }
                for group in resource_client.resource_groups.list()
            )
        except Exception as e:
            logger.error(f"Failed to discover resource groups: {e}")

        return groups

    def discover_network_interfaces(self) -> list[dict[str, Any]]:
        """Discover network interfaces and IP configurations."""
        if not hasattr(self, "NetworkManagementClient"):
            return []

        interfaces = []
        try:
            credential = self._get_credential()
            if not credential:
                return []

            network_client = self.NetworkManagementClient(credential, self.subscription_id)

            interfaces.extend(
                {
                    "nic_id": nic.id,
                    "name": nic.name,
                    "region": nic.location,
                    "mac_address": nic.mac_address,
                    "ip_configurations": [
                        {
                            "name": ip_config.name,
                            "private_ip": ip_config.private_ip_address,
                            "public_ip_id": (
                                ip_config.public_ip_address.id
                                if ip_config.public_ip_address
                                else None
                            ),
                        }
                        for ip_config in nic.ip_configurations or []
                    ],
                }
                for nic in network_client.network_interfaces.list_all()
            )
        except Exception as e:
            logger.error(f"Failed to discover network interfaces: {e}")

        return interfaces

    def discover_all(self) -> dict[str, list]:
        """Discover all Azure resources."""
        return {
            "virtual_machines": self.discover_virtual_machines(),
            "databases": self.discover_databases(),
            "storage_accounts": self.discover_storage_accounts(),
            "resource_groups": self.discover_resource_groups(),
            "network_interfaces": self.discover_network_interfaces(),
        }

    def get_resources_summary(self) -> dict[str, Any]:
        """Get summary of discovered resources."""
        by_type = {}
        by_region = {}

        for resource in self.resources:
            by_type[resource.resource_type] = by_type.get(resource.resource_type, 0) + 1
            by_region[resource.region] = by_region.get(resource.region, 0) + 1

        return {
            "total_resources": len(self.resources),
            "by_type": by_type,
            "by_region": by_region,
        }

    @staticmethod
    def _extract_resource_group(resource_id: str) -> str:
        """Resource group from an Azure resource ID.

        ARM returns both ``resourceGroups`` and ``resourcegroups``; the
        lookup used to be case-sensitive and gave "unknown" for the latter.
        """
        parts = (resource_id or "").split("/")
        for index, part in enumerate(parts[:-1]):
            if part.lower() == "resourcegroups":
                return parts[index + 1]
        return "unknown"
