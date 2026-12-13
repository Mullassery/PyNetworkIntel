"""Multi-cloud asset correlation and network path analysis."""

import logging
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class AssetMapping:
    """Represents a cross-cloud asset mapping."""

    asset_id: str
    asset_name: str
    asset_type: str
    cloud_sources: dict[str, str]  # cloud_platform -> resource_id
    primary_ip: str | None = None
    backup_ips: list[str] = None
    related_assets: list[str] = None

    def __post_init__(self):
        if self.backup_ips is None:
            self.backup_ips = []
        if self.related_assets is None:
            self.related_assets = []


class CloudCorrelationEngine:
    """Correlate assets across multiple cloud platforms."""

    def __init__(self):
        """Initialize correlation engine."""
        self.assets: dict[str, AssetMapping] = {}
        self.ip_to_asset: dict[str, str] = {}
        self.name_to_asset: dict[str, list[str]] = {}
        self._groups: dict[str, list[str]] = {}

    def add_resource(self, cloud: str, resource: Any) -> str:
        """Add a discovered resource (dict or *Resource dataclass); return its asset key.

        Assets are joined across clouds by public IP (globally routable, so a
        shared public IP really is the same endpoint) or, without one, by
        name. Private IPs only join resources within one cloud: 10.0.0.5 in
        AWS and in GCP are different hosts, but the old key (name + private
        IP) merged them into one "multi-cloud asset". Resources sharing a
        VPC/network or Azure resource group are linked as ``related_assets``
        so ``detect_resource_clusters`` finds them (nothing filled it before).
        """
        if hasattr(resource, "to_dict"):
            resource = resource.to_dict()
        resource_id = str(resource.get("resource_id", ""))
        resource_type = resource.get("resource_type", "")
        name = resource.get("name", "")
        public_ip = resource.get("public_ip")
        private_ip = resource.get("private_ip")

        asset_key = self._get_asset_key(name, private_ip, public_ip, cloud)
        existing = self.assets.get(asset_key)
        if existing and existing.cloud_sources.get(cloud) not in (None, resource_id):
            # A *different* resource in the same cloud already holds this
            # key (e.g. two VMs named "web"): keep them apart.
            asset_key = f"{cloud}:id:{resource_id}"

        if asset_key not in self.assets:
            self.assets[asset_key] = AssetMapping(
                asset_id=asset_key,
                asset_name=name,
                asset_type=resource_type,
                cloud_sources={cloud: resource_id},
                primary_ip=public_ip or private_ip,
            )
        else:
            asset = self.assets[asset_key]
            asset.cloud_sources[cloud] = resource_id
            for ip in (public_ip, private_ip):
                if ip and ip != asset.primary_ip and ip not in asset.backup_ips:
                    asset.backup_ips.append(ip)

        for ip in (public_ip, private_ip):
            if ip:
                self.ip_to_asset[ip] = asset_key

        keys = self.name_to_asset.setdefault(name, [])
        if asset_key not in keys:
            keys.append(asset_key)

        group = self._network_group(cloud, resource)
        if group:
            members = self._groups.setdefault(group, [])
            if asset_key not in members:
                for other in members:
                    self._relate(asset_key, other)
                members.append(asset_key)
        return asset_key

    def add_aws_resource(self, resource: Any):
        """Add AWS resource to correlation engine."""
        return self.add_resource("aws", resource)

    def add_azure_resource(self, resource: Any):
        """Add Azure resource to correlation engine."""
        return self.add_resource("azure", resource)

    def add_gcp_resource(self, resource: Any):
        """Add GCP resource to correlation engine."""
        return self.add_resource("gcp", resource)

    def _relate(self, a: str, b: str) -> None:
        if b not in self.assets[a].related_assets:
            self.assets[a].related_assets.append(b)
        if a not in self.assets[b].related_assets:
            self.assets[b].related_assets.append(a)

    @staticmethod
    def _network_group(cloud: str, resource: dict[str, Any]) -> str | None:
        meta = resource.get("metadata") or {}
        if resource.get("vpc_id"):
            return f"{cloud}:vpc:{resource['vpc_id']}"
        if meta.get("network"):
            return f"{cloud}:network:{meta['network']}"
        if resource.get("resource_group") and resource["resource_group"] != "unknown":
            return f"{cloud}:rg:{resource['resource_group'].lower()}"
        return None

    def find_duplicate_assets(self) -> list[dict[str, Any]]:
        """Find assets that exist in multiple cloud platforms."""
        duplicates = []

        for asset_key, asset in self.assets.items():
            if len(asset.cloud_sources) > 1:
                duplicates.append(
                    {
                        "asset_id": asset_key,
                        "asset_name": asset.asset_name,
                        "asset_type": asset.asset_type,
                        "clouds": list(asset.cloud_sources.keys()),
                        "resources": asset.cloud_sources,
                        "primary_ip": asset.primary_ip,
                    }
                )

        return duplicates

    def find_asset_by_ip(self, ip_address: str) -> AssetMapping | None:
        """Find asset by IP address."""
        asset_key = self.ip_to_asset.get(ip_address)
        if asset_key:
            return self.assets.get(asset_key)
        return None

    def find_assets_by_name(self, name: str) -> list[AssetMapping]:
        """Find assets by name."""
        asset_keys = self.name_to_asset.get(name, [])
        return [self.assets.get(key) for key in asset_keys if key in self.assets]

    def get_multi_cloud_inventory(self) -> dict[str, Any]:
        """Get complete multi-cloud inventory."""
        by_cloud: dict[str, int] = {"aws": 0, "azure": 0, "gcp": 0}
        by_type = {}
        multi_cloud_assets = 0

        for asset in self.assets.values():
            for cloud in asset.cloud_sources:
                by_cloud[cloud] = by_cloud.get(cloud, 0) + 1

            if len(asset.cloud_sources) > 1:
                multi_cloud_assets += 1

            asset_type = asset.asset_type
            by_type[asset_type] = by_type.get(asset_type, 0) + 1

        return {
            "total_unique_assets": len(self.assets),
            "multi_cloud_assets": multi_cloud_assets,
            "by_cloud": by_cloud,
            "by_type": by_type,
            "cloud_distribution": {k: v for k, v in by_cloud.items() if v > 0},
        }

    def analyze_network_paths(self) -> dict[str, Any]:
        """Analyze network paths between cloud platforms."""
        cloud_pairs = set()
        path_analysis = {}

        for asset in self.assets.values():
            clouds = sorted(asset.cloud_sources.keys())
            if len(clouds) >= 2:
                for i in range(len(clouds)):
                    for j in range(i + 1, len(clouds)):
                        pair = f"{clouds[i]}-{clouds[j]}"
                        cloud_pairs.add(pair)

        for pair in cloud_pairs:
            path_analysis[pair] = {
                "assets_spanning_clouds": 0,
                "connectivity_points": [],
            }

        for asset in self.assets.values():
            clouds = sorted(asset.cloud_sources.keys())
            if len(clouds) >= 2:
                for i in range(len(clouds)):
                    for j in range(i + 1, len(clouds)):
                        pair = f"{clouds[i]}-{clouds[j]}"
                        path_analysis[pair]["assets_spanning_clouds"] += 1
                        if asset.primary_ip:
                            path_analysis[pair]["connectivity_points"].append(asset.primary_ip)

        return {
            "cloud_pairs": list(cloud_pairs),
            "path_analysis": path_analysis,
            "total_cross_cloud_connections": len(cloud_pairs),
        }

    def detect_resource_clusters(self) -> list[dict[str, Any]]:
        """Detect clusters of related resources."""
        clusters = []
        visited = set()

        for asset_key, asset in self.assets.items():
            if asset_key in visited:
                continue

            # Start new cluster
            # "ips" used to start with this asset's IP and then add it again
            # when the asset itself was visited.
            cluster = {
                "cluster_id": asset_key,
                "assets": [asset_key],
                "clouds": set(asset.cloud_sources.keys()),
                "ips": [],
            }

            # Find related assets
            queue = [asset_key]
            while queue:
                current_key = queue.pop(0)
                if current_key in visited:
                    continue

                visited.add(current_key)
                current_asset = self.assets.get(current_key)

                if current_asset:
                    cluster["clouds"].update(current_asset.cloud_sources.keys())
                    if current_asset.primary_ip:
                        cluster["ips"].append(current_asset.primary_ip)

                    # Add related assets to queue
                    for related_key in current_asset.related_assets or []:
                        if related_key not in visited and related_key not in cluster["assets"]:
                            queue.append(related_key)
                            cluster["assets"].append(related_key)

            if len(cluster["assets"]) > 1 or len(cluster["clouds"]) > 1:
                cluster["clouds"] = list(cluster["clouds"])
                clusters.append(cluster)

        return clusters

    @staticmethod
    def _get_asset_key(
        name: str, private_ip: str | None, public_ip: str | None, cloud: str = ""
    ) -> str:
        """Asset key: public IP (cross-cloud), else name, else per-cloud private IP."""
        if public_ip:
            return f"ip:{public_ip}"
        if name:
            return f"name:{name}"
        if private_ip:
            return f"{cloud}:private:{private_ip}"
        return f"{cloud}:anonymous"
