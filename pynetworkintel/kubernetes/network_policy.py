"""Kubernetes network policy analysis."""

import logging
from typing import Any

from ._client import KubernetesClientMixin

logger = logging.getLogger(__name__)


def _attr(obj: Any, name: str) -> Any:
    """Read a client-model field named after a Python keyword.

    The kubernetes client stores ``from``/``except`` as ``_from``/``_except``
    (see ``attribute_map``). This module used to read ``from_``/``except_``,
    which raised AttributeError, so every policy with ingress rules failed to
    analyse. ``from_``/``except_`` are still accepted for duck-typed input.
    """
    for candidate in (name, name.lstrip("_") + "_"):
        if hasattr(obj, candidate):
            return getattr(obj, candidate)
    return None


class NetworkPolicyAnalyzer(KubernetesClientMixin):
    """Analyze Kubernetes network policies and identify gaps."""

    def _make_apis(self, api_client) -> None:
        self.networking_v1 = self.client.NetworkingV1Api(api_client)
        self.v1 = self.client.CoreV1Api(api_client)

    def analyze_network_policies(self, namespace: str | None = None) -> list[dict[str, Any]]:
        """Analyze network policies."""
        if not self._connect():
            return []

        policies = []
        try:
            if namespace:
                policy_list = self.networking_v1.list_namespaced_network_policy(namespace)
            else:
                policy_list = self.networking_v1.list_network_policy_for_all_namespaces()

            for policy in policy_list.items:
                ingress_rules = self._extract_ingress_rules(policy.spec.ingress)
                egress_rules = self._extract_egress_rules(policy.spec.egress)

                policies.append(
                    {
                        "namespace": policy.metadata.namespace,
                        "name": policy.metadata.name,
                        "pod_selector": (
                            (policy.spec.pod_selector.match_labels or {})
                            if policy.spec.pod_selector
                            else {}
                        ),
                        "pod_selector_expressions": len(
                            (policy.spec.pod_selector.match_expressions or [])
                            if policy.spec.pod_selector
                            else []
                        ),
                        "ingress_rules": ingress_rules,
                        "egress_rules": egress_rules,
                        "policy_types": self._effective_policy_types(policy.spec),
                    }
                )
        except Exception as e:
            logger.error(f"Failed to analyze network policies: {e}")

        return policies

    def find_namespaces_without_policies(self) -> list[dict[str, Any]]:
        """Find namespaces without network policies."""
        if not self._connect():
            return []

        vulnerable_namespaces = []
        try:
            for namespace in self.v1.list_namespace().items:
                ns_name = namespace.metadata.name

                # Skip kube-system and other system namespaces
                if ns_name.startswith("kube-"):
                    continue

                try:
                    policy_list = self.networking_v1.list_namespaced_network_policy(ns_name)
                    if not policy_list.items:
                        vulnerable_namespaces.append(
                            {
                                "namespace": ns_name,
                                "policies": 0,
                                "risk": "high",
                                "recommendation": "Implement network policies for pod-to-pod communication control",
                            }
                        )
                except Exception:
                    pass
        except Exception as e:
            logger.error(f"Failed to find unprotected namespaces: {e}")

        return vulnerable_namespaces

    def find_overly_permissive_policies(self) -> list[dict[str, Any]]:
        """Find network policies that are overly permissive."""
        if not self._connect():
            return []

        permissive_policies = []
        try:
            policies = self.analyze_network_policies()

            for policy in policies:
                # Kubernetes semantics: a policy type with *no* rules denies
                # that direction (the default-deny pattern), and an empty
                # podSelector just means "every pod in the namespace". The
                # old check reported default-deny as "allows all" and never
                # looked at the rules that really do allow everything.
                issues = []
                types_ = policy.get("policy_types", [])
                if "Ingress" in types_ and any(
                    self._rule_allows_all(rule, "from") for rule in policy.get("ingress_rules", [])
                ):
                    issues.append("Policy allows ingress from any source")
                if "Egress" in types_ and any(
                    self._rule_allows_all(rule, "to") for rule in policy.get("egress_rules", [])
                ):
                    issues.append("Policy allows egress to any destination")
                if (
                    issues
                    and not policy.get("pod_selector")
                    and not policy.get("pod_selector_expressions")
                ):
                    issues.append("Applies to every pod in the namespace")

                if issues:
                    permissive_policies.append(
                        {
                            "namespace": policy["namespace"],
                            "name": policy["name"],
                            "issues": issues,
                            "recommendation": "Restrict policy to specific pods and ports",
                        }
                    )
        except Exception as e:
            logger.error(f"Failed to find permissive policies: {e}")

        return permissive_policies

    def get_network_policy_coverage(self) -> dict[str, Any]:
        """Get network policy coverage summary."""
        if not self._connect():
            return {}

        try:
            all_policies = self.analyze_network_policies()
            unprotected = self.find_namespaces_without_policies()
            permissive = self.find_overly_permissive_policies()

            # kube-* namespaces are not evaluated, so they must not count as
            # "protected" either (they used to inflate coverage).
            total_namespaces = sum(
                1
                for ns in self.v1.list_namespace().items
                if not ns.metadata.name.startswith("kube-")
            )
            protected_namespaces = total_namespaces - len(unprotected)

            return {
                "total_namespaces": total_namespaces,
                "protected_namespaces": protected_namespaces,
                "coverage_percentage": (
                    (protected_namespaces / total_namespaces * 100) if total_namespaces > 0 else 0
                ),
                "total_policies": len(all_policies),
                "unprotected_namespaces": len(unprotected),
                "permissive_policies": len(permissive),
                "recommendation": (
                    "Implement network policies in all namespaces"
                    if len(unprotected) > 0
                    else "Good coverage, review permissive policies"
                ),
            }
        except Exception as e:
            logger.error(f"Failed to get network policy coverage: {e}")
            return {}

    @staticmethod
    def _effective_policy_types(spec) -> list[str]:
        """``spec.policyTypes``, or the API's default when it is unset:
        Ingress always, plus Egress when the policy has egress rules."""
        if spec.policy_types:
            return list(spec.policy_types)
        return ["Ingress", "Egress"] if spec.egress else ["Ingress"]

    @staticmethod
    def _rule_allows_all(rule: dict[str, Any], peers_key: str) -> bool:
        """A rule with no peers (any source/destination) or a /0 ipBlock."""
        peers = rule.get(peers_key) or []
        if not peers:
            return True
        return any(
            peer.get("type") == "ip_block"
            and peer.get("cidr") in ("0.0.0.0/0", "::/0")
            and not peer.get("except")
            for peer in peers
        )

    @staticmethod
    def _extract_ingress_rules(ingress_rules) -> list[dict[str, Any]]:
        """Extract ingress rules."""
        rules = []

        for rule in ingress_rules or []:
            rule_data = {
                "from": [],
                "ports": [],
            }

            # Extract 'from' selectors
            for from_selector in _attr(rule, "_from") or []:
                if from_selector.pod_selector:
                    rule_data["from"].append(
                        {
                            "type": "pod_selector",
                            "labels": from_selector.pod_selector.match_labels or {},
                        }
                    )
                if from_selector.namespace_selector:
                    rule_data["from"].append(
                        {
                            "type": "namespace_selector",
                            "labels": from_selector.namespace_selector.match_labels or {},
                        }
                    )
                if from_selector.ip_block:
                    rule_data["from"].append(
                        {
                            "type": "ip_block",
                            "cidr": from_selector.ip_block.cidr,
                            "except": _attr(from_selector.ip_block, "_except") or [],
                        }
                    )

            # Extract ports
            for port in rule.ports or []:
                rule_data["ports"].append(
                    {
                        "protocol": port.protocol or "TCP",
                        "port": port.port,
                    }
                )

            rules.append(rule_data)

        return rules

    @staticmethod
    def _extract_egress_rules(egress_rules) -> list[dict[str, Any]]:
        """Extract egress rules."""
        rules = []

        for rule in egress_rules or []:
            rule_data = {
                "to": [],
                "ports": [],
            }

            # Extract 'to' selectors
            for to_selector in rule.to or []:
                if to_selector.pod_selector:
                    rule_data["to"].append(
                        {
                            "type": "pod_selector",
                            "labels": to_selector.pod_selector.match_labels or {},
                        }
                    )
                if to_selector.namespace_selector:
                    rule_data["to"].append(
                        {
                            "type": "namespace_selector",
                            "labels": to_selector.namespace_selector.match_labels or {},
                        }
                    )
                if to_selector.ip_block:
                    rule_data["to"].append(
                        {
                            "type": "ip_block",
                            "cidr": to_selector.ip_block.cidr,
                            "except": _attr(to_selector.ip_block, "_except") or [],
                        }
                    )

            # Extract ports
            for port in rule.ports or []:
                rule_data["ports"].append(
                    {
                        "protocol": port.protocol or "TCP",
                        "port": port.port,
                    }
                )

            rules.append(rule_data)

        return rules
