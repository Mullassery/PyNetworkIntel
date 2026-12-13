"""Container and workload security analysis for Kubernetes."""

import logging
from typing import Any

from ._client import KubernetesClientMixin

logger = logging.getLogger(__name__)


class ContainerSecurityAnalyzer(KubernetesClientMixin):
    """Analyze container security configurations in Kubernetes workloads."""

    def _make_apis(self, api_client) -> None:
        self.v1 = self.client.CoreV1Api(api_client)
        self.apps_v1 = self.client.AppsV1Api(api_client)

    def _list_pods(self, namespace: str | None = None) -> list[Any]:
        if namespace:
            return list(self.v1.list_namespaced_pod(namespace).items)
        return list(self.v1.list_pod_for_all_namespaces().items)

    def _pods(self, namespace: str | None, pods: list[Any] | None, what: str) -> list[Any] | None:
        """``pods`` if given, else list them; None (logged) when unavailable."""
        if pods is not None:
            return pods
        if not self._connect():
            return None
        try:
            return self._list_pods(namespace)
        except Exception as e:
            logger.error(f"Failed to {what}: {e}")
            return None

    @staticmethod
    def _containers(pod) -> list[Any]:
        """App and init containers (init containers used to be skipped)."""
        return list(pod.spec.containers or []) + list(
            getattr(pod.spec, "init_containers", None) or []
        )

    def analyze_pod_security(
        self, namespace: str | None = None, pods: list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Analyze pod security contexts."""
        pods = self._pods(namespace, pods, "analyze pod security")
        if pods is None:
            return []
        security_issues = []
        for pod in pods:
            issues = self._check_pod_security(pod)
            if issues:
                security_issues.append(
                    {
                        "namespace": pod.metadata.namespace,
                        "pod_name": pod.metadata.name,
                        "issues": issues,
                        "risk_score": self._calculate_pod_risk(issues),
                    }
                )
        return security_issues

    def scan_container_images(
        self, namespace: str | None = None, pods: list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Check image references (tag/digest pinning, registry, known-EOL bases).

        This inspects the reference string only; it does not pull images or
        query a vulnerability database.
        """
        pods = self._pods(namespace, pods, "scan container images")
        if pods is None:
            return []
        images: dict[str, dict[str, Any]] = {}
        for pod in pods:
            for container in self._containers(pod):
                image = container.image
                if image and image not in images:
                    images[image] = {
                        "image": image,
                        "issues": self._check_image(image),
                        "risk_level": self._assess_image_risk(image),
                    }
        return list(images.values())

    def find_privileged_containers(
        self, namespace: str | None = None, pods: list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Find privileged containers."""
        pods = self._pods(namespace, pods, "find privileged containers")
        if pods is None:
            return []
        return [
            {
                "namespace": pod.metadata.namespace,
                "pod": pod.metadata.name,
                "container": container.name,
                "image": container.image,
            }
            for pod in pods
            for container in self._containers(pod)
            if container.security_context and container.security_context.privileged
        ]

    def find_containers_running_as_root(
        self, namespace: str | None = None, pods: list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Containers whose effective user may be root.

        The container's ``runAsUser`` overrides the pod's; ``runAsNonRoot``
        at either level makes the kubelet refuse to start the container as
        UID 0. Pod-level settings used to be ignored, so containers that
        inherited a non-root user were reported as root.
        """
        pods = self._pods(namespace, pods, "find root containers")
        if pods is None:
            return []
        return [
            {
                "namespace": pod.metadata.namespace,
                "pod": pod.metadata.name,
                "container": container.name,
                "image": container.image,
            }
            for pod in pods
            for container in self._containers(pod)
            if self._effective_runs_as_root(pod.spec.security_context, container.security_context)
        ]

    def check_resource_limits(
        self, namespace: str | None = None, pods: list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Check if containers have resource limits defined."""
        pods = self._pods(namespace, pods, "check resource limits")
        if pods is None:
            return []
        return [
            {
                "namespace": pod.metadata.namespace,
                "pod": pod.metadata.name,
                "container": container.name,
                "issue": "No resource limits defined",
            }
            for pod in pods
            for container in (pod.spec.containers or [])
            if not container.resources or not container.resources.limits
        ]

    def get_security_summary(self, namespace: str | None = None) -> dict[str, Any]:
        """Security summary from a single pod listing (it used to list every
        pod five times, and reported pods-with-issues as pods analyzed)."""
        pods = self._pods(namespace, None, "build security summary") or []
        pod_issues = self.analyze_pod_security(pods=pods)
        images = self.scan_container_images(pods=pods)
        privileged = self.find_privileged_containers(pods=pods)
        root_containers = self.find_containers_running_as_root(pods=pods)
        resource_issues = self.check_resource_limits(pods=pods)

        critical_issues = (
            len(privileged)
            + len(root_containers)
            + sum(1 for img in images if img.get("risk_level") == "high")
        )

        return {
            "total_pods_analyzed": len(pods),
            "pods_with_issues": len(pod_issues),
            "total_images_scanned": len(images),
            "critical_issues": critical_issues,
            "privileged_containers": len(privileged),
            "root_containers": len(root_containers),
            "missing_resource_limits": len(resource_issues),
            "recommendations": [
                "Remove privileged mode unless absolutely necessary",
                "Run containers as non-root users",
                "Define resource requests and limits",
                "Use read-only file systems where possible",
                "Implement network policies",
                "Scan images for vulnerabilities",
            ],
        }

    @staticmethod
    def _effective_runs_as_root(pod_ctx, container_ctx) -> bool:
        def field(ctx, name):
            return getattr(ctx, name, None) if ctx is not None else None

        if field(container_ctx, "run_as_non_root") or (
            field(container_ctx, "run_as_non_root") is None and field(pod_ctx, "run_as_non_root")
        ):
            return False
        user = field(container_ctx, "run_as_user")
        if user is None:
            user = field(pod_ctx, "run_as_user")
        # Unset means "whatever the image says", which is root for most images.
        return user is None or user == 0

    @staticmethod
    def _check_pod_security(pod) -> list[str]:
        """Check pod security context."""
        issues = []
        spec = pod.spec

        if spec.security_context is None or not spec.security_context.fs_group:
            issues.append("No fsGroup defined in pod security context")

        if spec.security_context and spec.security_context.run_as_user == 0:
            issues.append("Pod runs as root")

        for container in ContainerSecurityAnalyzer._containers(pod):
            if not container.security_context:
                issues.append(f"Container {container.name} has no security context")
            elif not container.security_context.read_only_root_filesystem:
                issues.append(f"Container {container.name} has writable root filesystem")

        return issues

    @staticmethod
    def _calculate_pod_risk(issues: list[str]) -> float:
        """Calculate risk score for a pod.

        "writable root filesystem" is checked before "runs as root": it
        contains the word "root" and used to be scored as running as root.
        """
        risk_score = 0.0

        for issue in issues:
            text = issue.lower()
            if "writable" in text:
                risk_score += 20
            elif "runs as root" in text:
                risk_score += 30
            elif "security context" in text:
                risk_score += 15

        return min(risk_score, 100)

    @staticmethod
    def _parse_image(image: str) -> tuple[str, str | None, str | None]:
        """Split ``[registry/]repo[:tag][@digest]`` into (name, tag, digest).

        A ``:port`` in the registry is not a tag (``registry:5000/app`` used
        to count as tagged).
        """
        name, _, digest = image.partition("@")
        last = name.rsplit("/", 1)[-1]
        tag = None
        if ":" in last:
            tag = last.rsplit(":", 1)[1]
            name = name[: -(len(tag) + 1)]
        return name, tag, digest or None

    @staticmethod
    def _uses_mutable_tag(image: str) -> bool:
        _, tag, digest = ContainerSecurityAnalyzer._parse_image(image)
        return digest is None and tag in (None, "latest")

    @staticmethod
    def _is_docker_hub(image: str) -> bool:
        name, _, _ = ContainerSecurityAnalyzer._parse_image(image)
        first = name.split("/", 1)[0]
        has_registry = "/" in name and ("." in first or ":" in first or first == "localhost")
        return not has_registry or first in ("docker.io", "index.docker.io")

    _EOL_BASES = ("ubuntu:14", "ubuntu:16", "centos:6", "centos:7", "debian:7", "debian:8")

    @classmethod
    def _check_image(cls, image: str) -> list[str]:
        """Check container image reference for security issues."""
        issues = []
        if cls._uses_mutable_tag(image):
            issues.append("Image uses 'latest' or no version tag")
        if cls._is_docker_hub(image):
            issues.append("Using official/public image without company registry")
        if any(base in image for base in cls._EOL_BASES):
            issues.append("Image uses outdated base OS")
        return issues

    @classmethod
    def _assess_image_risk(cls, image: str) -> str:
        """Assess risk level of container image."""
        risk_score = 0
        if cls._uses_mutable_tag(image):
            risk_score += 30
        if any(base in image for base in cls._EOL_BASES):
            risk_score += 40
        if cls._is_docker_hub(image):
            risk_score += 20

        if risk_score >= 50:
            return "high"
        elif risk_score >= 20:
            return "medium"
        else:
            return "low"
