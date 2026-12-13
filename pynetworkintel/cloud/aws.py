"""AWS cloud platform discovery and inventory management."""

import logging
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class AWSResource:
    resource_id: str
    resource_type: str
    region: str
    name: str
    state: str
    public_ip: str | None = None
    private_ip: str | None = None
    security_groups: list[str] = None
    subnet_id: str | None = None
    vpc_id: str | None = None
    tags: dict[str, str] = None
    metadata: dict[str, Any] = None

    def __post_init__(self):
        if self.security_groups is None:
            self.security_groups = []
        if self.tags is None:
            self.tags = {}
        if self.metadata is None:
            self.metadata = {}

    def to_dict(self):
        return asdict(self)


#: Fallback when the account's region list cannot be fetched.
DEFAULT_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ca-central-1",
    "sa-east-1",
]


class AWSDiscovery:
    """Discover and enumerate AWS resources across regions."""

    def __init__(
        self,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        regions: list[str] | None = None,
        *,
        session_token: str | None = None,
        profile_name: str | None = None,
        session: Any = None,
    ):
        """
        Initialize AWS discovery client.

        Args:
            access_key_id / secret_access_key / session_token: explicit keys.
                Omit them to use ``profile_name`` or boto3's default chain
                (environment, ~/.aws, instance/role credentials).
            regions: regions to scan; ``None`` asks EC2 for every region
                enabled on the account (falls back to ``DEFAULT_REGIONS``).
            session: an existing ``boto3.Session`` to use as-is.

        Every API call goes through this one session. Calls used to go
        through boto3's *default* session, so the supplied keys were ignored
        and whatever credentials the environment held were scanned instead.
        """
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.session_token = session_token
        self.profile_name = profile_name
        self.session = session
        self._regions = regions
        self.resources: list[AWSResource] = []
        self._resource_index: dict[tuple[str, str, str], int] = {}
        self.vpc_mappings: dict[str, list[str]] = {}
        self._initialized = False

        try:
            import boto3

            self.boto3 = boto3
        except ImportError:
            self.boto3 = None
            logger.warning('boto3 not installed. Install with: pip install "pynetworkintel[cloud]"')

    def _initialize_clients(self):
        """Create the boto3 session once."""
        if not self.boto3 or self._initialized:
            return
        try:
            if self.session is None:
                self.session = self.boto3.Session(
                    aws_access_key_id=self.access_key_id,
                    aws_secret_access_key=self.secret_access_key,
                    aws_session_token=self.session_token,
                    profile_name=self.profile_name,
                )
            self._initialized = True
        except Exception as e:
            logger.error(f"Failed to initialize AWS clients: {e}")

    def _ready(self) -> bool:
        if not self._initialized:
            self._initialize_clients()
        return self._initialized

    def _client(self, service: str, region: str | None = None):
        return self.session.client(service, region_name=region)

    @staticmethod
    def _paginate(client, operation: str, key: str, **kwargs) -> list[Any]:
        """Every page of a describe/list call (single calls stopped at one page)."""
        items: list[Any] = []
        for page in client.get_paginator(operation).paginate(**kwargs):
            items.extend(page.get(key, []))
        return items

    @property
    def regions(self) -> list[str]:
        if self._regions is None:
            self._regions = self._get_all_regions()
        return self._regions

    @regions.setter
    def regions(self, value: list[str]) -> None:
        self._regions = value

    def _get_all_regions(self) -> list[str]:
        """Regions enabled on the account, or ``DEFAULT_REGIONS`` if unavailable."""
        if self._ready():
            try:
                response = self._client("ec2", "us-east-1").describe_regions(AllRegions=False)
                regions = sorted(r["RegionName"] for r in response.get("Regions", []))
                if regions:
                    return regions
            except Exception as e:
                logger.warning(f"Could not list AWS regions, using defaults: {e}")
        return list(DEFAULT_REGIONS)

    def _remember(self, resource: AWSResource) -> None:
        key = (resource.resource_type, resource.region, resource.resource_id)
        position = self._resource_index.get(key)
        if position is None:
            self._resource_index[key] = len(self.resources)
            self.resources.append(resource)
        else:
            self.resources[position] = resource

    def discover_ec2_instances(self, region: str | None = None) -> list[AWSResource]:
        """Discover EC2 instances."""
        if not self._ready():
            return []

        instances = []
        for reg in [region] if region else self.regions:
            try:
                ec2 = self.session.resource("ec2", region_name=reg)
                for instance in ec2.instances.all():
                    resource = AWSResource(
                        resource_id=instance.id,
                        resource_type="ec2",
                        region=reg,
                        name=self._get_tag(instance.tags, "Name") or instance.id,
                        state=instance.state["Name"],
                        public_ip=instance.public_ip_address,
                        private_ip=instance.private_ip_address,
                        security_groups=[sg["GroupId"] for sg in instance.security_groups or []],
                        subnet_id=instance.subnet_id,
                        vpc_id=instance.vpc_id,
                        tags=self._tags_to_dict(instance.tags),
                        metadata={
                            "instance_type": instance.instance_type,
                            "launch_time": str(instance.launch_time),
                            "availability_zone": (instance.placement or {}).get("AvailabilityZone"),
                            "key_name": instance.key_name,
                        },
                    )
                    instances.append(resource)
                    self._remember(resource)
            except Exception as e:
                logger.error(f"Failed to discover EC2 instances in {reg}: {e}")

        return instances

    def discover_rds_instances(self, region: str | None = None) -> list[AWSResource]:
        """Discover RDS database instances."""
        if not self._ready():
            return []

        databases = []
        for reg in [region] if region else self.regions:
            try:
                rds = self._client("rds", reg)
                for db in self._paginate(rds, "describe_db_instances", "DBInstances"):
                    endpoint = db.get("Endpoint") or {}
                    resource = AWSResource(
                        resource_id=db["DBInstanceIdentifier"],
                        resource_type="rds",
                        region=reg,
                        name=db["DBInstanceIdentifier"],
                        state=db["DBInstanceStatus"],
                        security_groups=[
                            g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", [])
                        ],
                        vpc_id=(db.get("DBSubnetGroup") or {}).get("VpcId"),
                        metadata={
                            "engine": db.get("Engine"),
                            "engine_version": db.get("EngineVersion"),
                            "instance_class": db.get("DBInstanceClass"),
                            "multi_az": db.get("MultiAZ", False),
                            "endpoint": endpoint.get("Address"),
                            "port": endpoint.get("Port"),
                            "publicly_accessible": db.get("PubliclyAccessible", False),
                            "storage_encrypted": db.get("StorageEncrypted", False),
                        },
                    )
                    databases.append(resource)
                    self._remember(resource)
            except Exception as e:
                logger.error(f"Failed to discover RDS instances in {reg}: {e}")

        return databases

    def discover_s3_buckets(self) -> list[AWSResource]:
        """Discover S3 buckets."""
        if not self._ready():
            return []

        buckets = []
        try:
            s3 = self._client("s3")
            for bucket in s3.list_buckets().get("Buckets", []):
                bucket_name = bucket["Name"]
                try:
                    location = s3.get_bucket_location(Bucket=bucket_name).get("LocationConstraint")
                    # None means us-east-1; "EU" is the legacy name of eu-west-1.
                    region = {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(
                        location, location
                    )
                except Exception:
                    region = "unknown"

                resource = AWSResource(
                    resource_id=bucket_name,
                    resource_type="s3",
                    region=region,
                    name=bucket_name,
                    state="active",
                    metadata={"creation_date": str(bucket.get("CreationDate"))},
                )
                buckets.append(resource)
                self._remember(resource)
        except Exception as e:
            logger.error(f"Failed to discover S3 buckets: {e}")

        return buckets

    def discover_security_groups(self, region: str | None = None) -> list[dict[str, Any]]:
        """Discover security group configurations."""
        if not self._ready():
            return []

        sgs = []
        for reg in [region] if region else self.regions:
            try:
                ec2 = self._client("ec2", reg)
                sgs.extend(
                    {
                        "group_id": sg["GroupId"],
                        "group_name": sg["GroupName"],
                        "region": reg,
                        "vpc_id": sg.get("VpcId"),
                        "inbound_rules": sg.get("IpPermissions", []),
                        "outbound_rules": sg.get("IpPermissionsEgress", []),
                    }
                    for sg in self._paginate(ec2, "describe_security_groups", "SecurityGroups")
                )
            except Exception as e:
                logger.error(f"Failed to discover security groups in {reg}: {e}")

        return sgs

    def discover_vpc_networks(self, region: str | None = None) -> list[dict[str, Any]]:
        """Discover VPC networks and subnets (one subnet listing per region)."""
        if not self._ready():
            return []

        vpcs = []
        for reg in [region] if region else self.regions:
            try:
                ec2 = self._client("ec2", reg)
                subnets_by_vpc: dict[str, list[dict[str, Any]]] = {}
                for subnet in self._paginate(ec2, "describe_subnets", "Subnets"):
                    subnets_by_vpc.setdefault(subnet["VpcId"], []).append(
                        {
                            "subnet_id": subnet["SubnetId"],
                            "cidr_block": subnet["CidrBlock"],
                            "availability_zone": subnet["AvailabilityZone"],
                            "available_ips": subnet["AvailableIpAddressCount"],
                        }
                    )
                for vpc in self._paginate(ec2, "describe_vpcs", "Vpcs"):
                    vpc_id = vpc["VpcId"]
                    subnets = subnets_by_vpc.get(vpc_id, [])
                    vpcs.append(
                        {
                            "vpc_id": vpc_id,
                            "region": reg,
                            "cidr_block": vpc["CidrBlock"],
                            "state": vpc["State"],
                            "is_default": vpc.get("IsDefault", False),
                            "subnets": subnets,
                        }
                    )
                    self.vpc_mappings[vpc_id] = [s["subnet_id"] for s in subnets]
            except Exception as e:
                logger.error(f"Failed to discover VPCs in {reg}: {e}")

        return vpcs

    def discover_all(self) -> dict[str, list]:
        """Discover all AWS resources."""
        return {
            "ec2_instances": self.discover_ec2_instances(),
            "rds_databases": self.discover_rds_instances(),
            "s3_buckets": self.discover_s3_buckets(),
            "security_groups": self.discover_security_groups(),
            "vpcs": self.discover_vpc_networks(),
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
            "regions_scanned": len(self._regions or []),
        }

    @staticmethod
    def _get_tag(tags, key: str, default=None):
        """Extract tag value by key."""
        if not tags:
            return default
        for tag in tags:
            if tag.get("Key") == key:
                return tag.get("Value")
        return default

    @staticmethod
    def _tags_to_dict(tags) -> dict[str, str]:
        """Convert AWS tags list to dict."""
        if not tags:
            return {}
        return {tag.get("Key", ""): tag.get("Value", "") for tag in tags}
