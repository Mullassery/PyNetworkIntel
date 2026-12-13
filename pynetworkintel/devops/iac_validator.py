"""Infrastructure as Code validation and security scanning."""

import json
import logging
import re
from typing import Any

import yaml

logger = logging.getLogger(__name__)

#: Kinds whose pods are described by ``spec.template.spec`` (or, for
#: CronJob, ``spec.jobTemplate.spec.template.spec``).
_POD_TEMPLATE_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
}

_OPEN_CIDR = re.compile(r'"(0\.0\.0\.0/0|::/0)"')


class _CloudFormationLoader(yaml.SafeLoader):
    """SafeLoader that accepts CloudFormation short-form intrinsics.

    ``!Ref``, ``!Sub``, ``!GetAtt``... are not standard YAML tags, so plain
    ``yaml.safe_load`` rejected nearly every real template. They are loaded
    as their long form (``{"Ref": ...}``, ``{"Fn::Sub": ...}``).
    """


def _cfn_intrinsic(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    key = "Ref" if tag_suffix == "Ref" else f"Fn::{tag_suffix}"
    return {key: value}


_CloudFormationLoader.add_multi_constructor("!", _cfn_intrinsic)


class IaCValidator:
    """Validate Infrastructure as Code for security misconfigurations."""

    def __init__(self):
        """Initialize IaC validator."""
        self.findings: list[dict[str, Any]] = []

    def validate_terraform(self, tf_content: str) -> dict[str, Any]:
        """Validate Terraform configuration."""
        issues = []

        # Check for exposed database passwords
        # A quoted literal; "${var.x}" interpolations and "" are not secrets.
        if re.search(r'(?i)\bpassword\s*=\s*"(?!\$\{)[^"]+"', tf_content):
            issues.append(
                {
                    "type": "hardcoded_secret",
                    "severity": "critical",
                    "resource": "database",
                    "description": "Database password is hardcoded",
                    "recommendation": "Use Terraform variables or secrets management",
                }
            )

        # Check for public S3 buckets
        if re.search(r'acl\s*=\s*"public-read"', tf_content):
            issues.append(
                {
                    "type": "public_bucket",
                    "severity": "critical",
                    "resource": "S3",
                    "description": "S3 bucket is publicly readable",
                    "recommendation": "Use 'private' ACL and implement bucket policies",
                }
            )

        # Check for unencrypted storage
        if re.search(r"encrypted\s*=\s*false", tf_content):
            issues.append(
                {
                    "type": "unencrypted_storage",
                    "severity": "high",
                    "resource": "storage",
                    "description": "Storage is not encrypted",
                    "recommendation": "Enable encryption at rest",
                }
            )

        # Ingress open to the world (IPv4 or IPv6), in an inline ingress {}
        # block or an aws_security_group_rule of type "ingress". Egress to
        # 0.0.0.0/0 is normal and not reported.
        if any(_OPEN_CIDR.search(block) for block in self._terraform_ingress_blocks(tf_content)):
            issues.append(
                {
                    "type": "overly_permissive_sg",
                    "severity": "high",
                    "resource": "security_group",
                    "description": "Security group allows all ingress traffic",
                    "recommendation": "Restrict to specific CIDR blocks",
                }
            )

        # Check for missing MFA
        if re.search(r"mfa_delete\s*=\s*false", tf_content):
            issues.append(
                {
                    "type": "missing_mfa",
                    "severity": "medium",
                    "resource": "S3",
                    "description": "MFA delete is not enabled",
                    "recommendation": "Enable MFA delete for critical buckets",
                }
            )

        return {
            "iac_tool": "Terraform",
            "total_issues": len(issues),
            "issues": issues,
            "compliance_score": max(0, 100 - (len(issues) * 10)),
        }

    def validate_cloudformation(self, cf_content: str) -> dict[str, Any]:
        """Validate CloudFormation template."""
        issues = []

        try:
            if cf_content.lstrip().startswith("{"):
                template = json.loads(cf_content)
            else:
                template = yaml.load(cf_content, Loader=_CloudFormationLoader)
        except Exception:
            return {"error": "Failed to parse CloudFormation template"}
        if not isinstance(template, dict):
            return {"error": "Failed to parse CloudFormation template"}

        resources = template.get("Resources") or {}

        for resource_name, resource_config in resources.items():
            resource_type = resource_config.get("Type", "")
            properties = resource_config.get("Properties") or {}

            # Storage encryption applies to DB instances and clusters only (not
            # subnet/parameter groups). A cluster member inherits encryption
            # from its cluster, so instances with DBClusterIdentifier are skipped.
            if (
                resource_type == "AWS::RDS::DBCluster"
                or (
                    resource_type == "AWS::RDS::DBInstance"
                    and "DBClusterIdentifier" not in properties
                )
            ) and not properties.get("StorageEncrypted"):
                issues.append(
                    {
                        "type": "unencrypted_database",
                        "severity": "high",
                        "resource": resource_name,
                        "description": "RDS instance is not encrypted",
                    }
                )

            # Check S3 for public access
            if (
                "S3" in resource_type
                and properties.get("PublicAccessBlockConfiguration", {}).get("BlockPublicAcls")
                is False
            ):
                issues.append(
                    {
                        "type": "public_s3_bucket",
                        "severity": "critical",
                        "resource": resource_name,
                        "description": "S3 bucket allows public ACLs",
                    }
                )

            # Ingress from anywhere: inline rules on a SecurityGroup, or a
            # standalone SecurityGroupIngress resource; IPv4 and IPv6.
            if resource_type == "AWS::EC2::SecurityGroup":
                ingress_rules = properties.get("SecurityGroupIngress") or []
            elif resource_type == "AWS::EC2::SecurityGroupIngress":
                ingress_rules = [properties]
            else:
                ingress_rules = []
            issues.extend(
                {
                    "type": "overly_permissive_sg",
                    "severity": "high",
                    "resource": resource_name,
                    "description": "Security group allows all ingress",
                }
                for rule in ingress_rules
                if isinstance(rule, dict)
                and (rule.get("CidrIp") == "0.0.0.0/0" or rule.get("CidrIpv6") == "::/0")
            )

        return {
            "iac_tool": "CloudFormation",
            "total_issues": len(issues),
            "issues": issues,
            "compliance_score": max(0, 100 - (len(issues) * 10)),
        }

    def validate_kubernetes_manifests(self, manifest_content: str) -> dict[str, Any]:
        """Validate Kubernetes manifests."""
        issues = []

        try:
            manifests = [m for m in yaml.safe_load_all(manifest_content) if m]
        except Exception:
            return {"error": "Failed to parse Kubernetes manifests"}

        has_network_policy = any(
            isinstance(m, dict) and m.get("kind") == "NetworkPolicy" for m in manifests
        )

        for manifest in manifests:
            if not isinstance(manifest, dict):
                continue
            kind = manifest.get("kind", "")
            name = (manifest.get("metadata") or {}).get("name")
            pod_spec = self._pod_spec(manifest)

            # Pod-level checks apply to bare Pods and to every workload that
            # carries a pod template (previously only kind: Pod was checked).
            if pod_spec is not None:
                containers = list(pod_spec.get("containers") or []) + list(
                    pod_spec.get("initContainers") or []
                )
                for container in containers:
                    sec_context = container.get("securityContext") or {}
                    if sec_context.get("privileged"):
                        issues.append(
                            {
                                "type": "privileged_container",
                                "severity": "critical",
                                "resource": name,
                                "container": container.get("name"),
                                "description": "Container runs in privileged mode",
                            }
                        )

                    if not sec_context.get("readOnlyRootFilesystem"):
                        issues.append(
                            {
                                "type": "writable_filesystem",
                                "severity": "medium",
                                "resource": container.get("name"),
                                "description": "Root filesystem is writable",
                            }
                        )

                    if not (container.get("resources") or {}).get("limits"):
                        issues.append(
                            {
                                "type": "no_resource_limits",
                                "severity": "medium",
                                "resource": container.get("name"),
                                "description": "No resource limits defined",
                            }
                        )

            if kind in _POD_TEMPLATE_KINDS | {"CronJob"} and not has_network_policy:
                issues.append(
                    {
                        "type": "missing_network_policy",
                        "severity": "medium",
                        "resource": name,
                        "description": "No network policy defined",
                    }
                )

        return {
            "iac_tool": "Kubernetes",
            "total_issues": len(issues),
            "issues": issues,
            "compliance_score": max(0, 100 - (len(issues) * 10)),
        }

    def validate_docker_compose(self, compose_content: str) -> dict[str, Any]:
        """Validate Docker Compose configuration."""
        issues = []

        try:
            compose = yaml.safe_load(compose_content)
        except Exception:
            return {"error": "Failed to parse Docker Compose"}
        if not isinstance(compose, dict):
            return {"error": "Failed to parse Docker Compose"}

        services = compose.get("services") or {}

        for service_name, service_config in services.items():
            # Check for privileged mode
            if service_config.get("privileged"):
                issues.append(
                    {
                        "type": "privileged_container",
                        "severity": "critical",
                        "service": service_name,
                        "description": "Service runs in privileged mode",
                    }
                )

            # Ports published on every host interface. Short syntax
            # "8080:80" / "80" and long syntax {published, host_ip} both
            # count; binding to 127.0.0.1 / ::1 does not.
            issues.extend(
                {
                    "type": "public_port_binding",
                    "severity": "high",
                    "service": service_name,
                    "port": port,
                    "description": "Service exposes port publicly",
                }
                for port in service_config.get("ports") or []
                if self._compose_port_is_public(port)
            )

            # Literal secrets in environment (mapping or KEY=VALUE list form).
            # Empty values and ${VAR} interpolation come from the host
            # environment, so they are not hardcoded.
            issues.extend(
                {
                    "type": "hardcoded_secret",
                    "severity": "critical",
                    "service": service_name,
                    "variable": key,
                    "description": "Secret hardcoded in environment",
                }
                for key, value in self._compose_environment(service_config.get("environment"))
                if re.search(r"(?i)(password|passwd|secret|token|api_?key|private_?key)", key)
                and value not in (None, "")
                and not re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*(:?[-?][^}]*)?\}?", str(value))
            )

        return {
            "iac_tool": "Docker Compose",
            "total_issues": len(issues),
            "issues": issues,
            "compliance_score": max(0, 100 - (len(issues) * 10)),
        }

    def generate_remediation_plan(self, validation_results: dict[str, Any]) -> list[dict[str, Any]]:
        """Generate remediation plan from validation results."""
        issues = validation_results.get("issues", [])

        # Group by severity
        critical = [i for i in issues if i.get("severity") == "critical"]
        high = [i for i in issues if i.get("severity") == "high"]
        medium = [i for i in issues if i.get("severity") == "medium"]

        plan = []

        if critical:
            plan.append(
                {
                    "priority": 1,
                    "severity": "Critical",
                    "count": len(critical),
                    "action": "Fix immediately before deployment",
                    "issues": critical,
                }
            )

        if high:
            plan.append(
                {
                    "priority": 2,
                    "severity": "High",
                    "count": len(high),
                    "action": "Fix before production deployment",
                    "issues": high,
                }
            )

        if medium:
            plan.append(
                {
                    "priority": 3,
                    "severity": "Medium",
                    "count": len(medium),
                    "action": "Fix in next update cycle",
                    "issues": medium,
                }
            )

        return plan

    @staticmethod
    def _pod_spec(manifest: dict[str, Any]) -> dict[str, Any] | None:
        """The pod spec of a Pod or of a workload's pod template, else None."""
        kind = manifest.get("kind")
        spec = manifest.get("spec") or {}
        if kind == "Pod":
            return spec
        if kind == "CronJob":
            spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
            return (spec.get("template") or {}).get("spec") or {}
        if kind in _POD_TEMPLATE_KINDS:
            return (spec.get("template") or {}).get("spec") or {}
        return None

    @staticmethod
    def _terraform_ingress_blocks(tf_content: str) -> list[str]:
        """Bodies of ``ingress { ... }`` blocks and ingress security-group rules."""
        blocks = []
        for m in re.finditer(
            r'\bingress\s*\{|resource\s+"aws_security_group_rule"\s+"[^"]*"\s*\{', tf_content
        ):
            depth, i = 1, m.end()
            while i < len(tf_content) and depth:
                depth += {"{": 1, "}": -1}.get(tf_content[i], 0)
                i += 1
            body = tf_content[m.end() : i - 1]
            if m.group(0).startswith("ingress") or re.search(r'\btype\s*=\s*"ingress"', body):
                blocks.append(body)
        return blocks

    @staticmethod
    def _compose_port_is_public(port: Any) -> bool:
        local = ("127.", "localhost", "::1", "[::1]")
        if isinstance(port, dict):
            host_ip = str(port.get("host_ip") or "")
            return "published" in port and not host_ip.startswith(local)
        # "80" or 80 publishes to a random host port on all interfaces;
        # "0.0.0.0:8080:80" and "8080:80" publish on all interfaces too.
        return not str(port).startswith(local)

    @staticmethod
    def _compose_environment(env: Any) -> list[tuple[str, Any]]:
        if isinstance(env, dict):
            return [(str(k), v) for k, v in env.items()]
        pairs = []
        for item in env or []:
            key, sep, value = str(item).partition("=")
            pairs.append((key, value if sep else None))
        return pairs
