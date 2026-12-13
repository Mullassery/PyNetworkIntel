"""Kubernetes cluster/workload discovery and security analysis.

Real, working code - clusters are network infrastructure, so this is a
natural extension of "network intelligence." The `kubernetes` Python client
is lazy-imported and NOT part of the core install; the `kubernetes` extra
(`pip install pynetworkintel[kubernetes]`) pulls it in.
tests/test_kubernetes.py covers the analyzers with a stub client and
tests/test_kubernetes_real_models.py with the real client's models; live
clusters are not contacted in CI.
"""

from .discovery import KubernetesDiscovery
from .network_policy import NetworkPolicyAnalyzer
from .rbac import RBACAnalyzer
from .security import ContainerSecurityAnalyzer

__all__ = [
    "ContainerSecurityAnalyzer",
    "KubernetesDiscovery",
    "NetworkPolicyAnalyzer",
    "RBACAnalyzer",
]
