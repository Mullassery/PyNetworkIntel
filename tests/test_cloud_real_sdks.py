"""Cloud discovery against the real SDK object models (skipped without them).

The fakes in test_cloud.py cannot catch a misspelt SDK attribute; these
tests feed genuine boto3/botocore, compute_v1 and Azure model objects
through the discovery code. Install with ``pip install -e ".[cloud]"``.
"""

from types import SimpleNamespace as NS

import pytest

from pynetworkintel.cloud import AWSDiscovery, AzureDiscovery, GCPDiscovery


def test_aws_rds_and_vpcs_through_botocore_stubber():
    boto3 = pytest.importorskip("boto3")
    from botocore.stub import Stubber

    session = boto3.Session(
        aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="x", region_name="eu-west-1"
    )
    clients = {}

    def client(service, region_name=None):
        if service not in clients:
            real = session.client(service, region_name=region_name or "eu-west-1")
            clients[service] = (real, Stubber(real))
        return clients[service][0]

    aws = AWSDiscovery(session=NS(client=client), regions=["eu-west-1"])
    client("rds")
    client("ec2")
    rds_stub, ec2_stub = clients["rds"][1], clients["ec2"][1]
    rds_stub.add_response(
        "describe_db_instances",
        {
            "DBInstances": [
                {
                    "DBInstanceIdentifier": "db1",
                    "DBInstanceStatus": "available",
                    "Engine": "postgres",
                    "PubliclyAccessible": True,
                    "Endpoint": {"Address": "db1.example", "Port": 5432},
                    "DBSubnetGroup": {"VpcId": "vpc-1"},
                }
            ],
            "Marker": "next",
        },
    )
    rds_stub.add_response(
        "describe_db_instances",
        {"DBInstances": [{"DBInstanceIdentifier": "db2", "DBInstanceStatus": "creating"}]},
        {"Marker": "next"},
    )
    ec2_stub.add_response(
        "describe_subnets",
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
        },
    )
    ec2_stub.add_response(
        "describe_vpcs",
        {"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16", "State": "available"}]},
    )
    with rds_stub, ec2_stub:
        dbs = aws.discover_rds_instances()
        vpcs = aws.discover_vpc_networks()
        rds_stub.assert_no_pending_responses()
        ec2_stub.assert_no_pending_responses()
    assert [(d.resource_id, d.metadata["endpoint"]) for d in dbs] == [
        ("db1", "db1.example"),
        ("db2", None),
    ]
    assert vpcs[0]["subnets"][0]["subnet_id"] == "subnet-1"


def test_gcp_real_compute_protos(monkeypatch):
    compute_v1 = pytest.importorskip("google.cloud.compute_v1")
    pytest.importorskip("google.cloud.storage")

    vm = compute_v1.Instance(
        id=7,
        name="vm",
        status="RUNNING",
        machine_type="zones/z/machineTypes/e2-small",
        network_interfaces=[
            compute_v1.NetworkInterface(
                network_i_p="10.128.0.2",
                network="global/networks/default",
                access_configs=[compute_v1.AccessConfig(nat_i_p="34.1.1.1")],
            )
        ],
        disks=[compute_v1.AttachedDisk(source="zones/z/disks/boot")],
    )
    firewall = compute_v1.Firewall(
        name="ssh",
        network="global/networks/default",
        direction="INGRESS",
        priority=1000,
        source_ranges=["0.0.0.0/0"],
        allowed=[compute_v1.Allowed(I_p_protocol="tcp", ports=["22"])],
    )
    network = compute_v1.Network(name="legacy", I_pv4_range="10.240.0.0/16")
    scoped = compute_v1.InstancesScopedList(instances=[vm])

    gcp = GCPDiscovery("proj", credentials=object())
    monkeypatch.setattr(
        gcp.compute_v1,
        "InstancesClient",
        lambda credentials: NS(aggregated_list=lambda request: iter([("zones/z", scoped)])),
    )
    monkeypatch.setattr(
        gcp.compute_v1, "FirewallsClient", lambda credentials: NS(list=lambda request: [firewall])
    )
    monkeypatch.setattr(
        gcp.compute_v1, "NetworksClient", lambda credentials: NS(list=lambda request: [network])
    )

    (instance,) = gcp.discover_compute_instances()
    assert (instance.private_ip, instance.public_ip, instance.metadata["network"]) == (
        "10.128.0.2",
        "34.1.1.1",
        "default",
    )
    (rule,) = gcp.discover_firewall_rules()
    assert rule["allowed"] == [{"protocol": "tcp", "ports": ["22"]}]
    assert rule["source_ranges"] == ["0.0.0.0/0"]
    assert gcp.discover_networks()[0]["ipv4_range"] == "10.240.0.0/16"


def test_azure_real_models(monkeypatch):
    pytest.importorskip("azure.identity")
    from azure.mgmt.compute.models import (
        OSDisk,
        StorageProfile,
        VirtualMachine,
    )
    from azure.mgmt.storage.models import Sku, StorageAccount

    vm = VirtualMachine(
        location="westeurope",
        storage_profile=StorageProfile(os_disk=OSDisk(create_option="FromImage", os_type="Linux")),
    )
    vm.id = "/subscriptions/s/resourcegroups/RG/providers/Microsoft.Compute/virtualMachines/vm1"
    vm.name = "vm1"
    vm.provisioning_state = "Succeeded"
    account = StorageAccount(location="westeurope", sku=Sku(name="Standard_LRS"))
    account.id = "/subscriptions/s/resourceGroups/st/providers/x/storageAccounts/sa"
    account.name = "sa"
    account.provisioning_state = "Succeeded"
    account.allow_blob_public_access = False

    az = AzureDiscovery("sub", credential=object())
    monkeypatch.setattr(
        az,
        "ComputeManagementClient",
        lambda c, s: NS(virtual_machines=NS(list_all=lambda: [vm])),
    )
    monkeypatch.setattr(
        az,
        "StorageManagementClient",
        lambda c, s: NS(storage_accounts=NS(list=lambda: [account])),
    )
    (found_vm,) = az.discover_virtual_machines()
    assert (found_vm.resource_group, found_vm.state) == ("RG", "succeeded")
    assert found_vm.metadata["os_type"] == "Linux"
    (found_sa,) = az.discover_storage_accounts()
    assert found_sa.metadata["allow_blob_public_access"] is False
    assert found_sa.state == "succeeded"
