"""Shared Kubernetes API-client loading for the kubernetes/ analyzers.

Before this existed only ``KubernetesDiscovery`` loaded a kubeconfig. The
RBAC, NetworkPolicy and container-security analyzers built API objects on
the client library's default configuration (``http://localhost``), so on a
real cluster every call failed and returned ``[]`` unless a discovery object
happened to have loaded the global config first in the same process.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


def load_api_client(config_path: str | None = None, context: str | None = None) -> Any:
    """Return a ``kubernetes.client.ApiClient``.

    Uses the kubeconfig (``config_path`` or the default ``~/.kube/config`` /
    ``$KUBECONFIG``) and ``context``. When no kubeconfig path was given and
    none can be loaded, falls back to in-cluster service-account config, so
    the analyzers also work from a pod. The process-wide default
    configuration is never modified.
    """
    from kubernetes import client, config

    try:
        return config.new_client_from_config(config_file=config_path, context=context)
    except Exception as kubeconfig_error:
        if config_path or context:
            raise
        configuration = client.Configuration()
        try:
            config.load_incluster_config(client_configuration=configuration)
        except Exception:
            raise kubeconfig_error from None
        return client.ApiClient(configuration)


class KubernetesClientMixin:
    """Lazy, shared API-client setup for the kubernetes/ classes.

    Args:
        config_path: kubeconfig file; default ``~/.kube/config`` / ``$KUBECONFIG``.
        context: kubeconfig context to use.
        api_client: an existing ``kubernetes.client.ApiClient`` to reuse (for
            example ``KubernetesDiscovery(...).api_client``); skips loading.
    """

    def __init__(
        self,
        config_path: str | None = None,
        context: str | None = None,
        api_client: Any = None,
    ):
        self.config_path = config_path
        self.context = context
        self.api_client = api_client
        self._initialized = False
        try:
            from kubernetes import client

            self.client = client
        except ImportError:
            self.client = None
            logger.warning(
                'Kubernetes client not installed. Install with: pip install "pynetworkintel[kubernetes]"'
            )

    def _make_apis(self, api_client: Any) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def _connect(self) -> bool:
        """Load the client on first use; False when unavailable (logged)."""
        if self._initialized:
            return True
        if self.client is None:
            return False
        try:
            if self.api_client is None:
                self.api_client = load_api_client(self.config_path, self.context)
            self._make_apis(self.api_client)
            self._initialized = True
        except Exception as exc:
            logger.error(f"Failed to initialize Kubernetes client: {exc}")
        return self._initialized
