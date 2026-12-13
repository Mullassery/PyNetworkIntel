"""CI/CD pipeline security scanning."""

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

#: A full 40-hex commit SHA ref (``owner/repo@<sha>``, ``git+...@<sha>``).
_SHA_PIN = re.compile(r"@[0-9a-f]{40}\b")

#: github.event fields an outside contributor controls; see GitHub's
#: "Security hardening for GitHub Actions" untrusted-input list.
_UNTRUSTED_GITHUB_CONTEXT = (
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:"
    r"(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|(?:comment|review|review_comment)\.body"
    r"|pull_request\.head\.(?:ref|label|repo\.default_branch)"
    r"|pages\.[^}]*\.page_name"
    r"|commits\.[^}]*\.(?:message|author\.(?:email|name))"
    r"|head_commit\.(?:message|author\.(?:email|name))"
    r"|workflow_run\.(?:head_branch|head_commit\.message)"
    r"))"
)


class CICDPipelineScanner:
    """Scan CI/CD pipelines for security issues."""

    def __init__(self):
        """Initialize CI/CD scanner."""
        self.pipelines: list[dict[str, Any]] = []

    def scan_github_actions(self, workflow_content: str) -> dict[str, Any]:
        """Scan GitHub Actions workflow for security issues."""
        issues = []

        # Secrets echoed/printed on the same line they are referenced. The
        # old pattern ("secrets\.\w+.*echo|print|log") parsed as three
        # alternatives, so any line containing "print" or "log" (login,
        # changelog...) was reported as a secret leak.
        secret_line = self._find_line_number(
            workflow_content,
            r"(?=.*secrets\.\w+)(?=.*\b(?:echo|printf?|print|cat|tee|log)\b)",
        )
        if secret_line:
            issues.append(
                {
                    "type": "secret_exposure",
                    "severity": "critical",
                    "description": "Secrets may be logged to console",
                    "line": secret_line,
                }
            )

        # Attacker-controlled event fields interpolated with ${{ }} are
        # expanded before the shell runs: classic workflow injection.
        injection_line = self._find_line_number(workflow_content, _UNTRUSTED_GITHUB_CONTEXT)
        if injection_line:
            issues.append(
                {
                    "type": "command_injection",
                    "severity": "high",
                    "description": (
                        "Attacker-controlled github.event field (PR/issue title or body, "
                        "comment, branch name, commit message...) is interpolated into "
                        "the workflow; pass it through an env var instead"
                    ),
                    "line": injection_line,
                }
            )

        # Third-party actions must be pinned to a full commit SHA. Branches
        # (@main) and tags (@v4) can be moved by whoever controls the repo.
        unpinned = [
            ref
            for ref in re.findall(r"uses:\s*['\"]?([^\s'\"#]+)", workflow_content)
            if not ref.startswith(("./", "docker://")) and not _SHA_PIN.search(ref)
        ]
        if unpinned:
            issues.append(
                {
                    "type": "unpinned_action",
                    "severity": "medium",
                    "description": "Actions should be pinned to full commit SHAs, not branches or tags",
                    "actions": unpinned,
                }
            )

        # Check for permissions
        if not re.search(r"permissions:", workflow_content):
            issues.append(
                {
                    "type": "overly_permissive",
                    "severity": "high",
                    "description": "Workflow does not specify permissions (defaults to all)",
                }
            )

        return {
            "workflow": "GitHub Actions",
            "total_issues": len(issues),
            "issues": issues,
            "recommendations": self._get_cicd_recommendations(),
        }

    def scan_gitlab_ci(self, gitlab_ci_content: str) -> dict[str, Any]:
        """Scan GitLab CI configuration for security issues."""
        issues = []

        # Check for exposed variables
        if "expose_as_env_vars: true" in gitlab_ci_content:
            issues.append(
                {
                    "type": "exposed_variables",
                    "severity": "high",
                    "description": "Environment variables exposed as artifacts",
                }
            )

        # Sensitive files listed under an artifacts: block. The old pattern
        # ("artifacts:.*\.env|\.config|credentials") parsed as alternatives
        # and only looked at the artifacts: line itself.
        if any(
            re.search(r"(^|[/\s'\"-])(\.env\b|\.config\b|credentials|\.pem\b|\.key\b|id_rsa)", line)
            for line in self._yaml_block_lines(gitlab_ci_content, "artifacts")
        ):
            issues.append(
                {
                    "type": "sensitive_artifacts",
                    "severity": "critical",
                    "description": "Artifacts may contain sensitive configuration files",
                }
            )

        # Deploy jobs should target a (protectable) environment; both the
        # "environment: name" and the "environment:\n  name: x" forms count.
        if not re.search(
            r"^\s*environment:\s*(\S+|\n\s+name:\s*\S+)", gitlab_ci_content, re.MULTILINE
        ):
            issues.append(
                {
                    "type": "no_environment_protection",
                    "severity": "medium",
                    "description": "Deployments should target protected environments",
                }
            )

        return {
            "pipeline": "GitLab CI",
            "total_issues": len(issues),
            "issues": issues,
            "recommendations": self._get_cicd_recommendations(),
        }

    def scan_jenkins_pipeline(self, jenkinsfile_content: str) -> dict[str, Any]:
        """Scan Jenkinsfile for security issues."""
        issues = []

        # Check for hardcoded credentials
        if re.search(
            r'(?i)(password|passwd|secret|token)\s*=\s*["\'][^"\'$]+["\']', jenkinsfile_content
        ):
            issues.append(
                {
                    "type": "hardcoded_credentials",
                    "severity": "critical",
                    "description": "Credentials hardcoded in Jenkinsfile",
                }
            )

        # Groovy-interpolated (double-quoted) sh steps that splice in build
        # parameters or SCM-controlled values are injectable.
        if re.search(
            r'sh\s*\(?\s*"[^"]*\$\{?(params\.|env\.(BRANCH_NAME|CHANGE_|GIT_)|BUILD_|BRANCH_NAME|CHANGE_)',
            jenkinsfile_content,
        ):
            issues.append(
                {
                    "type": "build_variable_injection",
                    "severity": "high",
                    "description": "Build variables may be subject to injection attacks",
                }
            )

        # Credentials referenced (e.g. credentialsId) but never bound with
        # withCredentials or the environment-block credentials('id') helper.
        bound = "withCredentials" in jenkinsfile_content or re.search(
            r"credentials\s*\(", jenkinsfile_content
        )
        if not bound and re.search(r"(?i)credential", jenkinsfile_content):
            issues.append(
                {
                    "type": "missing_credential_binding",
                    "severity": "high",
                    "description": "Credentials not properly bound to steps",
                }
            )

        return {
            "pipeline": "Jenkins",
            "total_issues": len(issues),
            "issues": issues,
            "recommendations": self._get_cicd_recommendations(),
        }

    def detect_supply_chain_risks(self, pipeline_config: dict[str, Any]) -> dict[str, Any]:
        """Detect supply chain attack risks."""
        risks = []

        # Dependencies that are not pinned to an exact version or hash can
        # change underneath the pipeline (dependency confusion, takeover).
        dependencies = pipeline_config.get("dependencies", [])
        risks.extend(
            {
                "type": "unpinned_dependency",
                "dependency": dep,
                "severity": "high",
                "recommendation": "Pin to an exact version and verify hashes",
            }
            for dep in dependencies
            if not self._is_pinned_package(dep)
        )

        # Check for external container images
        images = pipeline_config.get("container_images", [])
        risks.extend(
            {
                "type": "untrusted_image",
                "image": image,
                "severity": "high",
                "recommendation": "Use official or trusted registry images",
            }
            for image in images
            if not self._is_official_image(image)
        )
        risks.extend(
            {
                "type": "unpinned_image",
                "image": image,
                "severity": "medium",
                "recommendation": "Pin images by @sha256 digest",
            }
            for image in images
            if "@sha256:" not in image
        )

        return {
            "supply_chain_risks": len(risks),
            "risks": risks,
            "recommendation": "Implement artifact attestation and SBOM verification",
        }

    def generate_hardening_recommendations(self) -> list[str]:
        """Generate CI/CD hardening recommendations."""
        return [
            "Enable branch protection rules",
            "Require signed commits for merges",
            "Implement automated security scanning",
            "Use short-lived credentials with automatic rotation",
            "Enable audit logging for all pipeline executions",
            "Implement approval gates for production deployments",
            "Scan container images before deployment",
            "Implement infrastructure as code scanning",
            "Enable SAST (static application security testing)",
            "Use dependency scanning tools",
        ]

    @staticmethod
    def _find_line_number(content: str, pattern: str) -> int:
        """Find line number of pattern in content."""
        for i, line in enumerate(content.split("\n"), 1):
            if re.search(pattern, line):
                return i
        return 0

    @staticmethod
    def _get_cicd_recommendations() -> list[str]:
        """Get CICD security recommendations."""
        return [
            "Use hardened runner images with minimal attack surface",
            "Implement secret scanning to prevent credential leaks",
            "Require MFA for deployments",
            "Use OIDC for cloud authentication (no long-lived credentials)",
            "Implement SBOM (Software Bill of Materials) generation",
            "Scan all artifacts for vulnerabilities",
            "Use minimal container base images",
        ]

    @staticmethod
    def _yaml_block_lines(content: str, key: str) -> list[str]:
        """Lines of every ``key:`` block: the key line plus deeper-indented lines."""
        lines = content.split("\n")
        out: list[str] = []
        for i, line in enumerate(lines):
            m = re.match(rf"^(\s*){re.escape(key)}:", line)
            if not m:
                continue
            indent = len(m.group(1))
            out.append(line)
            for nxt in lines[i + 1 :]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                out.append(nxt)
        return out

    @staticmethod
    def _is_pinned_package(spec: str) -> bool:
        """True for exact pins: ``pkg==1.2.3``, ``pkg@1.2.3``, ``--hash=``, or a commit SHA."""
        spec = spec.strip()
        return bool(
            "--hash=" in spec
            or re.search(r"===?\s*[\w.]+$", spec)
            or re.search(r"@\d[\w.+-]*$", spec)  # npm-style name@1.2.3
            or _SHA_PIN.search(spec)
        )

    @staticmethod
    def _is_official_image(image_name: str) -> bool:
        """Docker Hub official images and well-known vendor base images.

        Official Docker Hub images have no namespace (``python:3.12``) or the
        explicit ``docker.io/library/`` / ``library/`` prefix.
        """
        name = image_name.split("@", 1)[0]
        first = name.split("/", 1)[0]
        if "/" not in name:
            return True
        if name.startswith(("library/", "docker.io/library/", "index.docker.io/library/")):
            return True
        trusted_prefixes = (
            "gcr.io/distroless/",
            "mcr.microsoft.com/",
            "public.ecr.aws/docker/library/",
            "registry.k8s.io/",
            "cgr.dev/chainguard/",
        )
        return name.startswith(trusted_prefixes) and "." in first
