"""Basic coverage for the cloud/ module (multi-cloud asset discovery).

Live SDK calls (boto3/azure-mgmt/google-cloud) require real credentials and
are lazy-imported by design, so they're not exercised here. These tests
cover the parts that don't need a live cloud account: dataclasses and the
cross-cloud correlation engine.
"""

import os
import stat
import sys
import types
from types import SimpleNamespace as NS
from typing import ClassVar
from unittest import mock

import pytest

from pynetworkintel.cloud import (
    AWSDiscovery,
    AzureDiscovery,
    CloudCredentialManager,
    GCPDiscovery,
)
from pynetworkintel.cloud.aws import DEFAULT_REGIONS, AWSResource
from pynetworkintel.cloud.correlation import AssetMapping, CloudCorrelationEngine
from pynetworkintel.cloud.credentials import CredentialStoreError


class TestCloudCorrelationEngine:
    def test_add_aws_resource_creates_asset(self):
        engine = CloudCorrelationEngine()
        engine.add_aws_resource(
            {
                "resource_id": "i-0123456789",
                "resource_type": "ec2_instance",
                "name": "web-1",
                "public_ip": "203.0.113.10",
                "private_ip": "10.0.1.5",
            }
        )
        assert len(engine.assets) == 1
        asset = next(iter(engine.assets.values()))
        assert asset.cloud_sources["aws"] == "i-0123456789"
        assert asset.primary_ip == "203.0.113.10"

    def test_ip_lookup_tracks_public_and_private(self):
        engine = CloudCorrelationEngine()
        engine.add_aws_resource(
            {
                "resource_id": "i-1",
                "resource_type": "ec2_instance",
                "name": "web-1",
                "public_ip": "203.0.113.10",
                "private_ip": "10.0.1.5",
            }
        )
        assert "203.0.113.10" in engine.ip_to_asset
        assert "10.0.1.5" in engine.ip_to_asset

    def test_same_name_and_ip_reuses_asset_across_calls(self):
        engine = CloudCorrelationEngine()
        resource = {
            "resource_id": "i-1",
            "resource_type": "ec2_instance",
            "name": "web-1",
            "public_ip": "203.0.113.10",
            "private_ip": "10.0.1.5",
        }
        engine.add_aws_resource(resource)
        engine.add_aws_resource(resource)
        # adding the identical resource twice should not create two assets
        assert len(engine.assets) == 1


class TestAssetMapping:
    def test_defaults_are_independent_lists(self):
        a = AssetMapping(asset_id="a1", asset_name="a", asset_type="ec2", cloud_sources={})
        b = AssetMapping(asset_id="b1", asset_name="b", asset_type="ec2", cloud_sources={})
        a.backup_ips.append("1.2.3.4")
        assert b.backup_ips == []


# --------------------------------------------------------------------------
# Broader coverage (2026-12-13). SDKs are replaced by fakes; the real-SDK
# shape checks live in tests/test_cloud_real_sdks.py.
# --------------------------------------------------------------------------


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return iter(self.pages)


class FakeAWSClient:
    def __init__(self, data, region):
        self.data, self.region = data, region

    def get_paginator(self, op):
        if op in self.data.get("fail", set()):
            raise RuntimeError(f"{op} failed")
        return FakePaginator(self.data[op].get(self.region, []))

    def describe_regions(self, AllRegions):
        if "describe_regions" in self.data.get("fail", set()):
            raise RuntimeError("denied")
        return {"Regions": [{"RegionName": r} for r in self.data["regions"]]}

    def list_buckets(self):
        return {"Buckets": [{"Name": n, "CreationDate": "2026"} for n in self.data["buckets"]]}

    def get_bucket_location(self, Bucket):
        loc = self.data["bucket_locations"][Bucket]
        if isinstance(loc, Exception):
            raise loc
        return {"LocationConstraint": loc}


class FakeSession:
    def __init__(self, data):
        self.data, self.calls = data, []

    def client(self, service, region_name=None):
        self.calls.append((service, region_name))
        return FakeAWSClient(self.data, region_name)

    def resource(self, service, region_name=None):
        self.calls.append((f"{service}-resource", region_name))
        if "ec2_resource" in self.data.get("fail", set()):
            raise RuntimeError("ec2 down")
        return NS(instances=NS(all=lambda: self.data["instances"].get(region_name, [])))


def aws_data():
    instance = NS(
        id="i-1",
        tags=[{"Key": "Name", "Value": "web"}, {"Key": "env", "Value": "prod"}],
        state={"Name": "running"},
        public_ip_address="203.0.113.10",
        private_ip_address="10.0.0.5",
        security_groups=[{"GroupId": "sg-1"}],
        subnet_id="subnet-1",
        vpc_id="vpc-1",
        instance_type="t3.micro",
        launch_time="2026-01-01",
        placement={"AvailabilityZone": "eu-west-1a"},
        key_name="k",
    )
    return {
        "regions": ["eu-west-1", "us-east-1"],
        "instances": {
            "eu-west-1": [
                instance,
                NS(
                    **{
                        **vars(instance),
                        "id": "i-2",
                        "tags": None,
                        "placement": None,
                        "security_groups": None,
                    }
                ),
            ]
        },
        "describe_db_instances": {
            "eu-west-1": [
                {
                    "DBInstances": [
                        {
                            "DBInstanceIdentifier": "db1",
                            "DBInstanceStatus": "available",
                            "Endpoint": {"Address": "db1.x", "Port": 5432},
                            "PubliclyAccessible": True,
                            "DBSubnetGroup": {"VpcId": "vpc-1"},
                            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-2"}],
                        }
                    ]
                },
                {"DBInstances": [{"DBInstanceIdentifier": "db2", "DBInstanceStatus": "creating"}]},
            ]
        },
        "describe_security_groups": {
            "eu-west-1": [
                {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web"}]},
                {"SecurityGroups": [{"GroupId": "sg-2", "GroupName": "db", "VpcId": "vpc-1"}]},
            ]
        },
        "describe_subnets": {
            "eu-west-1": [
                {
                    "Subnets": [
                        {
                            "SubnetId": "subnet-1",
                            "VpcId": "vpc-1",
                            "CidrBlock": "10.0.0.0/24",
                            "AvailabilityZone": "eu-west-1a",
                            "AvailableIpAddressCount": 250,
                        }
                    ]
                }
            ]
        },
        "describe_vpcs": {
            "eu-west-1": [
                {
                    "Vpcs": [
                        {
                            "VpcId": "vpc-1",
                            "CidrBlock": "10.0.0.0/16",
                            "State": "available",
                            "IsDefault": False,
                        },
                        {"VpcId": "vpc-2", "CidrBlock": "10.1.0.0/16", "State": "available"},
                    ]
                }
            ]
        },
        "buckets": ["logs", "eu-legacy", "broken"],
        "bucket_locations": {"logs": None, "eu-legacy": "EU", "broken": PermissionError("denied")},
    }


@pytest.fixture
def fake_boto3(monkeypatch):
    created = []

    class Session(FakeSession):
        def __init__(self, **kwargs):
            super().__init__(aws_data())
            self.kwargs = kwargs
            created.append(self)

    module = types.ModuleType("boto3")
    module.Session = Session
    module.client = module.resource = mock.Mock(side_effect=AssertionError("default session used"))
    monkeypatch.setitem(sys.modules, "boto3", module)
    module.created = created
    return module


class TestAWSDiscovery:
    def test_supplied_keys_are_the_session_used(self, fake_boto3):
        """Regression: calls went through boto3's default session, ignoring the keys."""
        aws = AWSDiscovery("AKIA", "secret", regions=["eu-west-1"], session_token="tok")
        found = aws.discover_ec2_instances()
        (session,) = fake_boto3.created
        assert session.kwargs == {
            "aws_access_key_id": "AKIA",
            "aws_secret_access_key": "secret",
            "aws_session_token": "tok",
            "profile_name": None,
        }
        assert fake_boto3.client.call_count == 0
        assert [(r.resource_id, r.name, r.vpc_id) for r in found] == [
            ("i-1", "web", "vpc-1"),
            ("i-2", "i-2", "vpc-1"),
        ]
        assert found[0].tags == {"Name": "web", "env": "prod"}
        assert found[1].metadata["availability_zone"] is None

    def test_regions_come_from_the_account(self, fake_boto3):
        aws = AWSDiscovery(profile_name="audit")
        assert aws.regions == ["eu-west-1", "us-east-1"]
        assert fake_boto3.created[0].kwargs["profile_name"] == "audit"

    def test_region_listing_failure_falls_back(self, fake_boto3):
        session = FakeSession({**aws_data(), "fail": {"describe_regions"}})
        assert AWSDiscovery(session=session).regions == DEFAULT_REGIONS
        assert fake_boto3.created == []

    def test_paginated_inventory(self, fake_boto3):
        """Regression: describe_* calls returned only their first page."""
        aws = AWSDiscovery(regions=["eu-west-1"])
        dbs = aws.discover_rds_instances()
        assert [d.resource_id for d in dbs] == ["db1", "db2"]
        assert dbs[0].metadata["publicly_accessible"] is True
        assert dbs[0].security_groups == ["sg-2"] and dbs[0].vpc_id == "vpc-1"
        assert [g["group_id"] for g in aws.discover_security_groups()] == ["sg-1", "sg-2"]
        vpcs = aws.discover_vpc_networks()
        assert [(v["vpc_id"], len(v["subnets"])) for v in vpcs] == [("vpc-1", 1), ("vpc-2", 0)]
        assert aws.vpc_mappings == {"vpc-1": ["subnet-1"], "vpc-2": []}

    def test_s3_regions(self, fake_boto3):
        buckets = {b.name: b.region for b in AWSDiscovery(regions=[]).discover_s3_buckets()}
        assert buckets == {"logs": "us-east-1", "eu-legacy": "eu-west-1", "broken": "unknown"}

    def test_discover_all_summary_and_no_duplicates(self, fake_boto3):
        aws = AWSDiscovery(regions=["eu-west-1", "us-east-1"])
        result = aws.discover_all()
        assert {k: len(v) for k, v in result.items()} == {
            "ec2_instances": 2,
            "rds_databases": 2,
            "s3_buckets": 3,
            "security_groups": 2,
            "vpcs": 2,
        }
        aws.discover_ec2_instances("eu-west-1")
        summary = aws.get_resources_summary()
        assert summary["total_resources"] == 7
        assert summary["by_type"] == {"ec2": 2, "rds": 2, "s3": 3}
        assert summary["regions_scanned"] == 2

    def test_errors_are_contained(self, fake_boto3):
        fail = {
            "ec2_resource",
            "describe_db_instances",
            "describe_security_groups",
            "describe_vpcs",
        }
        aws = AWSDiscovery(session=FakeSession({**aws_data(), "fail": fail}), regions=["eu-west-1"])
        assert aws.discover_ec2_instances() == aws.discover_rds_instances() == []
        assert aws.discover_security_groups() == aws.discover_vpc_networks() == []
        broken = AWSDiscovery(session=NS(client=mock.Mock(side_effect=RuntimeError)), regions=[])
        assert broken.discover_s3_buckets() == []

    def test_session_creation_failure_and_missing_boto3(self, fake_boto3, monkeypatch):
        fake_boto3.Session = mock.Mock(side_effect=ValueError("bad profile"))
        assert AWSDiscovery(profile_name="x", regions=["a"]).discover_ec2_instances() == []
        monkeypatch.setitem(sys.modules, "boto3", None)
        aws = AWSDiscovery(regions=None)
        assert aws.discover_s3_buckets() == []
        assert aws.regions == DEFAULT_REGIONS
        aws.regions = ["x"]
        assert aws.regions == ["x"]

    def test_tag_helpers(self):
        assert AWSDiscovery._get_tag(None, "Name", "d") == "d"
        assert AWSDiscovery._get_tag([{"Key": "a", "Value": "b"}], "Name", "d") == "d"
        assert AWSDiscovery._tags_to_dict(None) == {}
        assert AWSResource("i", "ec2", "r", "n", "s").to_dict()["security_groups"] == []


def _azure_modules(monkeypatch, data, fail=()):
    def client_cls(attr_ops):
        class Client:
            def __init__(self, credential, subscription_id):
                self.credential, self.subscription_id = credential, subscription_id
                for attr, ops in attr_ops.items():
                    setattr(
                        self,
                        attr,
                        NS(
                            **{
                                op: (lambda key: lambda: _serve(key))(key)
                                for op, key in ops.items()
                            }
                        ),
                    )

        return Client

    def _serve(key):
        if key in fail:
            raise RuntimeError(f"{key} failed")
        return data[key]

    mods = {
        "azure": types.ModuleType("azure"),
        "azure.identity": types.ModuleType("azure.identity"),
        "azure.mgmt": types.ModuleType("azure.mgmt"),
        "azure.mgmt.compute": types.ModuleType("azure.mgmt.compute"),
        "azure.mgmt.network": types.ModuleType("azure.mgmt.network"),
        "azure.mgmt.rdbms": types.ModuleType("azure.mgmt.rdbms"),
        "azure.mgmt.rdbms.postgresql_flexibleservers": types.ModuleType("pg"),
        "azure.mgmt.resource": types.ModuleType("azure.mgmt.resource"),
        "azure.mgmt.storage": types.ModuleType("azure.mgmt.storage"),
    }
    mods["azure.identity"].ClientSecretCredential = lambda **kw: NS(kind="sp", **kw)
    mods["azure.identity"].DefaultAzureCredential = lambda: NS(kind="default")
    mods["azure.mgmt.compute"].ComputeManagementClient = client_cls(
        {"virtual_machines": {"list_all": "vms"}}
    )
    mods["azure.mgmt.network"].NetworkManagementClient = client_cls(
        {"network_interfaces": {"list_all": "nics"}}
    )
    mods["azure.mgmt.rdbms.postgresql_flexibleservers"].PostgreSQLManagementClient = client_cls(
        {"servers": {"list": "pg"}}
    )
    mods["azure.mgmt.resource"].ResourceManagementClient = client_cls(
        {"resource_groups": {"list": "groups"}}
    )
    mods["azure.mgmt.storage"].StorageManagementClient = client_cls(
        {"storage_accounts": {"list": "storage"}}
    )
    for name, mod in mods.items():
        monkeypatch.setitem(sys.modules, name, mod)


AZ_ID = "/subscriptions/s/resourcegroups/RG-Prod/providers/Microsoft.Compute/virtualMachines/vm1"


def azure_data():
    return {
        "vms": [
            NS(
                id=AZ_ID,
                location="westeurope",
                name="vm1",
                tags=None,
                vm_id="u1",
                provisioning_state="Succeeded",
                storage_profile=NS(os_disk=NS(os_type="Linux")),
            )
        ],
        "pg": [
            NS(
                id="/subscriptions/s/resourceGroups/db/providers/x/servers/pg1",
                location="westeurope",
                name="pg1",
                tags={"t": "1"},
                version="16",
                administrator_login="admin",
                sku=NS(name="B1"),
                state="Ready",
                fully_qualified_domain_name="pg1.postgres",
            )
        ],
        "storage": [
            NS(
                id="/subscriptions/s/resourceGroups/st/providers/x/storageAccounts/sa",
                location="westeurope",
                name="sa",
                tags=None,
                kind="StorageV2",
                sku="Standard_LRS",
                access_tier="Hot",
                provisioning_state="Succeeded",
                allow_blob_public_access=True,
                enable_https_traffic_only=False,
                minimum_tls_version="TLS1_0",
            )
        ],
        "groups": [NS(name="RG-Prod", location="westeurope", tags=None)],
        "nics": [
            NS(
                id="nic",
                name="nic1",
                location="westeurope",
                mac_address="00-11",
                ip_configurations=[
                    NS(name="ip1", private_ip_address="10.0.0.4", public_ip_address=NS(id="pip")),
                    NS(name="ip2", private_ip_address="10.0.0.5", public_ip_address=None),
                ],
            )
        ],
    }


class TestAzureDiscovery:
    def test_inventory_and_real_state(self, monkeypatch):
        _azure_modules(monkeypatch, azure_data())
        az = AzureDiscovery("sub", "cid", "secret", "tid")
        result = az.discover_all()
        assert {k: len(v) for k, v in result.items()} == {
            "virtual_machines": 1,
            "databases": 1,
            "storage_accounts": 1,
            "resource_groups": 1,
            "network_interfaces": 1,
        }
        vm = result["virtual_machines"][0]
        # Regression: lowercase "resourcegroups" gave "unknown"; state was hardcoded.
        assert (vm.resource_group, vm.state) == ("RG-Prod", "succeeded")
        assert result["databases"][0].state == "ready"
        assert result["databases"][0].metadata["fqdn"] == "pg1.postgres"
        assert result["storage_accounts"][0].metadata["allow_blob_public_access"] is True
        assert result["network_interfaces"][0]["ip_configurations"][1]["public_ip_id"] is None
        assert az._get_credential().kind == "sp"
        az.discover_virtual_machines()
        assert az.get_resources_summary()["total_resources"] == 3

    def test_default_credential_and_injected(self, monkeypatch):
        _azure_modules(monkeypatch, azure_data())
        assert AzureDiscovery("sub")._get_credential().kind == "default"
        cred = NS(kind="mine")
        assert AzureDiscovery("sub", credential=cred)._get_credential() is cred

    def test_errors_and_missing_sdk(self, monkeypatch):
        _azure_modules(monkeypatch, azure_data(), fail={"vms", "pg", "storage", "groups", "nics"})
        az = AzureDiscovery("sub")
        assert all(v == [] for v in az.discover_all().values())
        monkeypatch.setitem(sys.modules, "azure.identity", None)
        bare = AzureDiscovery("sub")
        assert bare._get_credential() is None
        assert all(v == [] for v in bare.discover_all().values())

    def test_no_credential_short_circuits(self, monkeypatch):
        _azure_modules(monkeypatch, azure_data())
        az = AzureDiscovery("sub")
        with mock.patch.object(AzureDiscovery, "_get_credential", return_value=None):
            assert all(v == [] for v in az.discover_all().values())

    @pytest.mark.parametrize(
        ("rid", "rg"),
        [
            (AZ_ID, "RG-Prod"),
            ("/subscriptions/s/resourceGroups/a/x", "a"),
            ("", "unknown"),
            ("/x/resourceGroups", "unknown"),
        ],
    )
    def test_extract_resource_group(self, rid, rg):
        assert AzureDiscovery._extract_resource_group(rid) == rg


class _Proto(NS):
    pass


def _gcp_modules(monkeypatch, fail=()):
    def guard(key, value):
        if key in fail:
            raise RuntimeError(f"{key} failed")
        return value

    compute = types.ModuleType("google.cloud.compute_v1")
    nic = _Proto(
        network_i_p="10.128.0.2",
        access_configs=[_Proto(nat_i_p="34.1.1.1")],
        network="projects/p/global/networks/default",
    )
    vm = _Proto(
        id=42,
        name="vm",
        status="RUNNING",
        labels={"a": "b"},
        network_interfaces=[nic],
        machine_type="zones/z/machineTypes/e2-small",
        disks=[_Proto(source="zones/z/disks/boot")],
        creation_timestamp="t",
    )
    bare_vm = _Proto(
        id=43,
        name="bare",
        status="TERMINATED",
        labels=None,
        network_interfaces=[],
        machine_type="",
        disks=[],
        creation_timestamp="t",
    )
    compute.InstancesClient = lambda credentials: NS(
        aggregated_list=lambda request: guard(
            "instances",
            iter(
                [
                    ("zones/us-central1-a", _Proto(instances=[vm, bare_vm])),
                    ("zones/eu-west1-b", _Proto(instances=[])),
                ]
            ),
        )
    )
    compute.AggregatedListInstancesRequest = lambda project: NS(project=project)
    allowed = [_Proto(I_p_protocol="tcp", ports=["22"])]
    fw = _Proto(
        name="ssh",
        network="projects/p/global/networks/default",
        direction="INGRESS",
        priority=1000,
        disabled=False,
        source_ranges=["0.0.0.0/0"],
        destination_ranges=[],
        allowed=allowed,
        denied=[_Proto(I_p_protocol="all", ports=None)],
    )
    compute.FirewallsClient = lambda credentials: NS(list=lambda request: guard("firewalls", [fw]))
    compute.ListFirewallsRequest = lambda project: NS(project=project)
    net = _Proto(
        name="default",
        auto_create_subnetworks=True,
        I_pv4_range="",
        subnetworks=["regions/r/subnetworks/default"],
    )
    compute.NetworksClient = lambda credentials: NS(list=lambda request: guard("networks", [net]))
    compute.ListNetworksRequest = lambda project: NS(project=project)

    storage = types.ModuleType("google.cloud.storage")
    bucket = NS(
        name="b1",
        location="EU",
        labels=None,
        time_created="t",
        storage_class="STANDARD",
        versioning_enabled=True,
    )
    storage.Client = lambda project, credentials: NS(
        list_buckets=lambda: guard("buckets", [bucket])
    )

    google = types.ModuleType("google")
    cloud = types.ModuleType("google.cloud")
    cloud.compute_v1, cloud.storage = compute, storage
    auth = types.ModuleType("google.auth")
    auth.default = mock.Mock(return_value=(NS(kind="adc"), "proj"))
    google.auth, google.cloud = auth, cloud
    oauth2 = types.ModuleType("google.oauth2")
    sa = types.ModuleType("google.oauth2.service_account")
    sa.Credentials = NS(from_service_account_file=mock.Mock(return_value=NS(kind="sa")))
    oauth2.service_account = sa
    transport = types.ModuleType("google.auth.transport")
    treq = types.ModuleType("google.auth.transport.requests")

    pages = [
        {
            "items": [
                {
                    "name": "sql1",
                    "region": "us-central1",
                    "state": "RUNNABLE",
                    "databaseVersion": "POSTGRES_16",
                    "settings": {"tier": "db-f1"},
                    "ipAddresses": [
                        {"type": "PRIMARY", "ipAddress": "35.1.1.1"},
                        {"type": "PRIVATE", "ipAddress": "10.0.0.9"},
                    ],
                }
            ],
            "nextPageToken": "p2",
        },
        {"items": [{"name": "sql2"}]},
    ]

    class AuthorizedSession:
        calls: ClassVar[list] = []

        def __init__(self, credentials):
            self.credentials = credentials

        def get(self, url, params, timeout):
            guard("sql", None)
            AuthorizedSession.calls.append((url, dict(params)))
            body = pages[len(AuthorizedSession.calls) - 1]
            return NS(raise_for_status=lambda: None, json=lambda: body)

    treq.AuthorizedSession = AuthorizedSession
    for name, mod in {
        "google": google,
        "google.cloud": cloud,
        "google.cloud.compute_v1": compute,
        "google.cloud.storage": storage,
        "google.auth": auth,
        "google.oauth2": oauth2,
        "google.oauth2.service_account": sa,
        "google.auth.transport": transport,
        "google.auth.transport.requests": treq,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return NS(auth=auth, sa=sa, session=AuthorizedSession)


class TestGCPDiscovery:
    def test_usable_without_sql_v1_and_real_field_names(self, monkeypatch):
        """Regression: importing google.cloud.sql_v1 disabled the whole class, and
        network_ip / i_p_protocol / ipv4_range raised for every object."""
        g = _gcp_modules(monkeypatch)
        gcp = GCPDiscovery("proj")
        result = gcp.discover_all()
        vm = result["compute_instances"][0]
        assert (vm.resource_id, vm.private_ip, vm.public_ip, vm.region) == (
            "42",
            "10.128.0.2",
            "34.1.1.1",
            "us-central1-a",
        )
        assert vm.metadata["network"] == "default" and vm.metadata["boot_disk"] == "boot"
        assert result["compute_instances"][1].metadata["machine_type"] is None
        assert result["firewall_rules"][0]["allowed"] == [{"protocol": "tcp", "ports": ["22"]}]
        assert result["firewall_rules"][0]["denied"] == [{"protocol": "all", "ports": []}]
        assert result["networks"][0] == {
            "name": "default",
            "auto_create_subnetworks": True,
            "ipv4_range": None,
            "subnetworks": ["default"],
        }
        assert result["storage_buckets"][0].region == "EU"

        sql = result["cloud_sql"]
        assert [(s.name, s.public_ip, s.private_ip) for s in sql] == [
            ("sql1", "35.1.1.1", "10.0.0.9"),
            ("sql2", None, None),
        ]
        assert g.session.calls == [
            ("https://sqladmin.googleapis.com/v1/projects/proj/instances", {}),
            ("https://sqladmin.googleapis.com/v1/projects/proj/instances", {"pageToken": "p2"}),
        ]
        assert g.auth.default.call_args.kwargs == {
            "scopes": ["https://www.googleapis.com/auth/cloud-platform"]
        }
        gcp.discover_compute_instances()
        assert gcp.get_resources_summary()["total_resources"] == 5

    def test_service_account_file_does_not_touch_environment(self, monkeypatch):
        """Regression: credentials_path set GOOGLE_APPLICATION_CREDENTIALS process-wide."""
        g = _gcp_modules(monkeypatch)
        monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
        gcp = GCPDiscovery("proj", "/keys/sa.json")
        assert gcp._get_credentials().kind == "sa"
        assert "GOOGLE_APPLICATION_CREDENTIALS" not in os.environ
        g.sa.Credentials.from_service_account_file.assert_called_once_with(
            "/keys/sa.json", scopes=["https://www.googleapis.com/auth/cloud-platform"]
        )
        injected = NS(kind="given")
        assert GCPDiscovery("p", credentials=injected)._get_credentials() is injected

    def test_errors_and_missing_libraries(self, monkeypatch):
        _gcp_modules(monkeypatch, fail={"instances", "firewalls", "networks", "buckets", "sql"})
        assert all(v == [] for v in GCPDiscovery("p").discover_all().values())

        g = _gcp_modules(monkeypatch)
        g.auth.default.side_effect = RuntimeError("no ADC")
        assert all(v == [] for v in GCPDiscovery("p").discover_all().values())

        monkeypatch.setitem(sys.modules, "google.cloud.compute_v1", None)
        monkeypatch.setitem(sys.modules, "google.cloud", None)
        bare = GCPDiscovery("p")
        assert bare._get_credentials() is None
        assert all(v == [] for v in bare.discover_all().values())


class TestCredentialStore:
    def test_round_trip_and_permissions(self, tmp_path):
        store = CloudCredentialManager(str(tmp_path / "cloud"))
        store.store_aws_credentials("prod", "AKIA", "s", ["eu-west-1"])
        store.store_aws_credentials("dev", "AKIB", "t")
        store.store_azure_credentials("main", "sub", "cid", "sec", "tid")
        store.store_gcp_credentials("g", "proj", "/k.json")

        assert store.load_aws_credentials("prod")["regions"] == ["eu-west-1"]
        assert store.load_azure_credentials("main")["tenant_id"] == "tid"
        assert store.load_gcp_credentials("g") == {
            "project_id": "proj",
            "credentials_path": "/k.json",
        }
        assert store.get_aws_profiles() == ["prod", "dev"]
        assert store.get_azure_profiles() == ["main"] and store.get_gcp_profiles() == ["g"]
        if os.name == "posix":
            assert stat.S_IMODE((tmp_path / "cloud").stat().st_mode) == 0o700
            for f in ("aws", "azure", "gcp"):
                assert stat.S_IMODE((tmp_path / "cloud" / f"{f}.json").stat().st_mode) == 0o600
        assert not list((tmp_path / "cloud").glob(".*.tmp"))

        store.delete_aws_profile("dev")
        store.delete_aws_profile("missing")
        store.delete_azure_profile("main")
        store.delete_gcp_profile("g")
        assert store.get_aws_profiles() == ["prod"]
        assert store.get_azure_profiles() == store.get_gcp_profiles() == []

    def test_corrupt_file_is_not_silently_wiped(self, tmp_path):
        """Regression: a corrupt file was treated as empty and overwritten."""
        store = CloudCredentialManager(str(tmp_path))
        (tmp_path / "aws.json").write_text("{not json")
        with pytest.raises(CredentialStoreError):
            store.store_aws_credentials("new", "a", "b")
        assert (tmp_path / "aws.json").read_text() == "{not json"
        assert store.load_aws_credentials("x") is None
        assert store.get_aws_profiles() == []
        store.delete_aws_profile("x")
        (tmp_path / "gcp.json").write_text("[1, 2]")
        assert store.get_gcp_profiles() == []

    def test_missing_files(self, tmp_path):
        store = CloudCredentialManager(str(tmp_path))
        assert store.load_aws_credentials("x") is None
        assert store.load_azure_credentials("x") is None
        assert store.load_gcp_credentials("x") is None
        assert store.get_aws_profiles() == []
        store.delete_gcp_profile("x")
        with pytest.raises(ValueError):
            store._path("oracle")

    def test_failed_write_leaves_no_temp_file(self, tmp_path):
        store = CloudCredentialManager(str(tmp_path))
        with mock.patch("json.dump", side_effect=OSError("disk full")), pytest.raises(OSError):
            store.store_gcp_credentials("g", "p", "/k")
        assert list(tmp_path.iterdir()) == []

    def test_default_location(self, tmp_path, monkeypatch):
        monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
        assert CloudCredentialManager().config_dir == tmp_path / ".pynetworkintel" / "cloud"


class TestCorrelationExtended:
    def test_private_ip_alone_does_not_merge_clouds(self):
        """Regression: name + private IP merged unrelated hosts across clouds."""
        engine = CloudCorrelationEngine()
        engine.add_aws_resource({"resource_id": "i-1", "private_ip": "10.0.0.5"})
        engine.add_gcp_resource({"resource_id": "42", "private_ip": "10.0.0.5"})
        assert len(engine.assets) == 2
        assert engine.find_duplicate_assets() == []

    def test_public_ip_and_name_correlate_across_clouds(self):
        engine = CloudCorrelationEngine()
        engine.add_aws_resource(
            {
                "resource_id": "i-1",
                "name": "edge",
                "public_ip": "203.0.113.7",
                "private_ip": "10.0.0.1",
            }
        )
        engine.add_azure_resource(
            {"resource_id": "/az/1", "name": "edge-az", "public_ip": "203.0.113.7"}
        )
        engine.add_gcp_resource({"resource_id": "g-1", "name": "api", "private_ip": "10.1.0.1"})
        engine.add_aws_resource({"resource_id": "i-9", "name": "api", "private_ip": "10.2.0.1"})
        dupes = {d["asset_id"]: sorted(d["clouds"]) for d in engine.find_duplicate_assets()}
        assert dupes == {"ip:203.0.113.7": ["aws", "azure"], "name:api": ["aws", "gcp"]}
        api = engine.assets["name:api"]
        assert api.primary_ip == "10.1.0.1" and api.backup_ips == ["10.2.0.1"]
        assert engine.find_asset_by_ip("10.0.0.1").asset_id == "ip:203.0.113.7"
        assert engine.find_asset_by_ip("1.1.1.1") is None
        assert [a.asset_id for a in engine.find_assets_by_name("api")] == ["name:api"]

        inv = engine.get_multi_cloud_inventory()
        assert inv["multi_cloud_assets"] == 2
        assert inv["cloud_distribution"] == {"aws": 2, "azure": 1, "gcp": 1}
        paths = engine.analyze_network_paths()
        assert sorted(paths["cloud_pairs"]) == ["aws-azure", "aws-gcp"]
        assert paths["path_analysis"]["aws-azure"]["connectivity_points"] == ["203.0.113.7"]

    def test_same_name_different_resources_in_one_cloud_stay_apart(self):
        engine = CloudCorrelationEngine()
        engine.add_aws_resource({"resource_id": "i-1", "name": "web"})
        engine.add_aws_resource({"resource_id": "i-2", "name": "web"})
        assert sorted(engine.assets) == ["aws:id:i-2", "name:web"]
        assert len(engine.find_assets_by_name("web")) == 2

    def test_clusters_from_shared_networks_accept_dataclasses(self):
        """Regression: related_assets was never filled, so clusters never formed."""
        engine = CloudCorrelationEngine()
        engine.add_aws_resource(
            AWSResource("i-1", "ec2", "r", "web", "running", private_ip="10.0.0.1", vpc_id="vpc-1")
        )
        engine.add_aws_resource(AWSResource("db-1", "rds", "r", "db", "available", vpc_id="vpc-1"))
        engine.add_aws_resource(AWSResource("i-3", "ec2", "r", "lonely", "running", vpc_id="vpc-2"))
        engine.add_gcp_resource(
            {"resource_id": "g", "name": "g1", "metadata": {"network": "default"}}
        )
        engine.add_gcp_resource(
            {"resource_id": "h", "name": "g2", "metadata": {"network": "default"}}
        )
        engine.add_azure_resource({"resource_id": "a", "name": "a1", "resource_group": "RG"})
        engine.add_azure_resource({"resource_id": "b", "name": "a2", "resource_group": "rg"})
        engine.add_azure_resource({"resource_id": "c", "name": "a3", "resource_group": "unknown"})
        engine.add_aws_resource(
            AWSResource("i-1", "ec2", "r", "web", "running", private_ip="10.0.0.1", vpc_id="vpc-1")
        )
        clusters = sorted(sorted(c["assets"]) for c in engine.detect_resource_clusters())
        assert clusters == [["name:a1", "name:a2"], ["name:db", "name:web"], ["name:g1", "name:g2"]]
        web = next(c for c in engine.detect_resource_clusters() if "name:web" in c["assets"])
        assert web["ips"] == ["10.0.0.1"]

    def test_anonymous_and_empty(self):
        engine = CloudCorrelationEngine()
        assert engine.add_resource("aws", {}) == "aws:anonymous"
        assert engine.analyze_network_paths()["total_cross_cloud_connections"] == 0
        engine.add_resource("oci", {"resource_id": "x", "name": "n"})
        assert engine.get_multi_cloud_inventory()["by_cloud"]["oci"] == 1
