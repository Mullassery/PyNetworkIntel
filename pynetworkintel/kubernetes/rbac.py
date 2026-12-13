"""Kubernetes RBAC (Role-Based Access Control) analysis."""

import logging
from typing import Any

from ._client import KubernetesClientMixin

logger = logging.getLogger(__name__)


class RBACAnalyzer(KubernetesClientMixin):
    """Analyze Kubernetes RBAC policies and identify security issues."""

    def _make_apis(self, api_client) -> None:
        self.rbac_v1 = self.client.RbacAuthorizationV1Api(api_client)

    def analyze_roles(self, namespace: str | None = None) -> list[dict[str, Any]]:
        """Analyze roles and identify overprivileged roles."""
        if not self._connect():
            return []

        roles = []
        try:
            if namespace:
                role_list = self.rbac_v1.list_namespaced_role(namespace)
            else:
                role_list = self.rbac_v1.list_role_for_all_namespaces()

            for role in role_list.items:
                permissions = self._extract_permissions(role.rules)
                risk_score = self._calculate_role_risk(permissions)

                roles.append(
                    {
                        "name": role.metadata.name,
                        "namespace": role.metadata.namespace,
                        "permissions": permissions,
                        "risk_score": risk_score,
                        "risk_level": self._get_risk_level(risk_score),
                        "recommendations": self._get_role_recommendations(permissions),
                    }
                )
        except Exception as e:
            logger.error(f"Failed to analyze roles: {e}")

        return roles

    def analyze_cluster_roles(self) -> list[dict[str, Any]]:
        """Analyze cluster-wide roles."""
        if not self._connect():
            return []

        roles = []
        try:
            for role in self.rbac_v1.list_cluster_role().items:
                permissions = self._extract_permissions(role.rules)
                risk_score = self._calculate_role_risk(permissions)

                roles.append(
                    {
                        "name": role.metadata.name,
                        "type": "cluster_role",
                        "permissions": permissions,
                        "risk_score": risk_score,
                        "risk_level": self._get_risk_level(risk_score),
                        "recommendations": self._get_role_recommendations(permissions),
                    }
                )
        except Exception as e:
            logger.error(f"Failed to analyze cluster roles: {e}")

        return roles

    def analyze_role_bindings(self, namespace: str | None = None) -> list[dict[str, Any]]:
        """Analyze role bindings and identify risky assignments."""
        if not self._connect():
            return []

        bindings = []
        try:
            if namespace:
                binding_list = self.rbac_v1.list_namespaced_role_binding(namespace)
            else:
                binding_list = self.rbac_v1.list_role_binding_for_all_namespaces()

            for binding in binding_list.items:
                subjects = [
                    {
                        "kind": subject.kind,
                        "name": subject.name,
                        "namespace": subject.namespace,
                    }
                    for subject in (binding.subjects or [])
                ]

                bindings.append(
                    {
                        "name": binding.metadata.name,
                        "namespace": binding.metadata.namespace,
                        "role": binding.role_ref.name,
                        "role_kind": binding.role_ref.kind,
                        "subjects": subjects,
                        "risk_level": self._assess_binding_risk(subjects, binding.role_ref.name),
                    }
                )
        except Exception as e:
            logger.error(f"Failed to analyze role bindings: {e}")

        return bindings

    def analyze_cluster_role_bindings(self) -> list[dict[str, Any]]:
        """Analyze cluster-wide role bindings."""
        if not self._connect():
            return []

        bindings = []
        try:
            for binding in self.rbac_v1.list_cluster_role_binding().items:
                subjects = [
                    {
                        "kind": subject.kind,
                        "name": subject.name,
                        "namespace": subject.namespace,
                    }
                    for subject in (binding.subjects or [])
                ]

                bindings.append(
                    {
                        "name": binding.metadata.name,
                        "role": binding.role_ref.name,
                        "role_kind": binding.role_ref.kind,
                        "subjects": subjects,
                        "risk_level": self._assess_binding_risk(subjects, binding.role_ref.name),
                    }
                )
        except Exception as e:
            logger.error(f"Failed to analyze cluster role bindings: {e}")

        return bindings

    def find_overprivileged_service_accounts(
        self, min_risk_level: str = "high"
    ) -> list[dict[str, Any]]:
        """Service accounts bound to roles at or above ``min_risk_level``.

        Joins RoleBindings and ClusterRoleBindings to the Role/ClusterRole
        they reference (scored by ``_calculate_role_risk``). One entry per
        service account and role, worst first. This used to be a stub that
        always returned ``[]``.
        """
        if not self._connect():
            return []

        order = ["low", "medium", "high", "critical"]
        threshold = order.index(min_risk_level)
        role_risk: dict[tuple[str, str | None, str], tuple[float, list]] = {}
        for role in self.analyze_cluster_roles():
            role_risk[("ClusterRole", None, role["name"])] = (
                role["risk_score"],
                role["permissions"],
            )
        for role in self.analyze_roles():
            role_risk[("Role", role["namespace"], role["name"])] = (
                role["risk_score"],
                role["permissions"],
            )

        found: dict[tuple, dict[str, Any]] = {}
        for binding in self.analyze_role_bindings() + self.analyze_cluster_role_bindings():
            kind = binding.get("role_kind") or "ClusterRole"
            key = (kind, binding.get("namespace") if kind == "Role" else None, binding["role"])
            score, permissions = role_risk.get(key, (None, []))
            if score is None:
                continue
            level = self._get_risk_level(score)
            if order.index(level) < threshold:
                continue
            for subject in binding["subjects"]:
                if subject.get("kind") != "ServiceAccount":
                    continue
                sa_ns = subject.get("namespace") or binding.get("namespace")
                ident = (sa_ns, subject["name"], kind, binding["role"])
                found.setdefault(
                    ident,
                    {
                        "service_account": subject["name"],
                        "namespace": sa_ns,
                        "role": binding["role"],
                        "role_kind": kind,
                        "binding": binding["name"],
                        "scope": binding.get("namespace", "cluster"),
                        "risk_score": score,
                        "risk_level": level,
                        "permissions": permissions,
                    },
                )
        return sorted(
            found.values(),
            key=lambda x: (-x["risk_score"], x["namespace"] or "", x["service_account"]),
        )

    def get_rbac_summary(self) -> dict[str, Any]:
        """Get RBAC security summary."""
        roles = self.analyze_roles()
        cluster_roles = self.analyze_cluster_roles()

        # "critical" roles (e.g. */*/*) used to be left out of this count.
        high_risk = sum(
            1 for r in roles + cluster_roles if r.get("risk_level") in ("high", "critical")
        )

        return {
            "total_roles": len(roles),
            "total_cluster_roles": len(cluster_roles),
            "high_risk_roles": high_risk,
            "recommendations": [
                "Review roles with wildcard permissions",
                "Implement least privilege principle",
                "Audit service account permissions",
                "Use network policies alongside RBAC",
            ],
        }

    @staticmethod
    def _extract_permissions(rules) -> list[dict[str, Any]]:
        """Extract permissions from role rules."""
        permissions = []

        for rule in rules or []:
            permission = {
                # Missing apiGroups is not a wildcard (non-resource URL rules
                # have none); it used to be scored as "*".
                "api_groups": rule.api_groups or [],
                "resources": rule.resources or [],
                "verbs": rule.verbs or [],
                "resource_names": rule.resource_names or [],
            }
            permissions.append(permission)

        return permissions

    @staticmethod
    def _calculate_role_risk(permissions: list[dict]) -> float:
        """Calculate risk score for a role (0-100)."""
        risk_score = 0.0

        for perm in permissions:
            # Wildcard resources
            if "*" in perm.get("resources", []):
                risk_score += 30

            # Wildcard verbs
            if "*" in perm.get("verbs", []):
                risk_score += 30

            # Wildcard API groups
            if "*" in perm.get("api_groups", []):
                risk_score += 20

            # Critical resources
            critical = ["secrets", "clusterroles", "clusterrolebindings", "configmaps"]
            if any(r in critical for r in perm.get("resources", [])):
                risk_score += 15

            # Dangerous verbs
            dangerous = ["*", "create", "delete", "deletecollection"]
            if any(v in dangerous for v in perm.get("verbs", [])):
                risk_score += 10

        return min(risk_score, 100)

    @staticmethod
    def _get_risk_level(risk_score: float) -> str:
        """Convert risk score to risk level."""
        if risk_score >= 70:
            return "critical"
        elif risk_score >= 50:
            return "high"
        elif risk_score >= 30:
            return "medium"
        else:
            return "low"

    @staticmethod
    def _get_role_recommendations(permissions: list[dict]) -> list[str]:
        """Get recommendations for role improvements."""
        recommendations = []

        for perm in permissions:
            if "*" in perm.get("resources", []):
                recommendations.append("Specify specific resources instead of wildcards")

            if "*" in perm.get("verbs", []):
                recommendations.append(
                    "Limit verbs to only what's necessary (get, list, watch, etc.)"
                )

            if "secrets" in perm.get("resources", []):
                recommendations.append(
                    "Restrict access to secrets - consider using sealed-secrets or external-secrets"
                )

        # Top 3 unique, in a stable order (a set made this nondeterministic).
        return list(dict.fromkeys(recommendations))[:3]

    @staticmethod
    def _assess_binding_risk(subjects: list[dict], role_name: str | None = None) -> str:
        """Risk of a binding from who it grants to, and what it grants."""
        names = {subject.get("name") for subject in subjects}
        if "system:unauthenticated" in names:
            return "critical"
        if names & {"system:anonymous", "system:authenticated"}:
            return "high"
        if role_name == "cluster-admin":
            return "high"
        if "default" in names:
            return "medium"
        return "low"
