"""Cloud asset discovery (AWS/Azure/GCP).

Real, working code - a natural extension of "network intelligence" into
hybrid/cloud infrastructure. Cloud SDKs (boto3, azure-mgmt-*,
google-cloud-*) are lazy-imported and NOT part of the core install; the
`cloud` extra (`pip install pynetworkintel[cloud]`) pulls them in.
tests/test_cloud.py covers every discovery path with fake SDKs and
tests/test_cloud_real_sdks.py checks the real SDK object models; live cloud
APIs are not called in CI.
"""

from .aws import AWSDiscovery
from .azure import AzureDiscovery
from .correlation import CloudCorrelationEngine
from .credentials import CloudCredentialManager
from .gcp import GCPDiscovery

__all__ = [
    "AWSDiscovery",
    "AzureDiscovery",
    "CloudCorrelationEngine",
    "CloudCredentialManager",
    "GCPDiscovery",
]
