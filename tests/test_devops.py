"""Basic coverage for the devops/ module (CI/CD & IaC static scanning).

Real, self-contained regex-based analysis - no external services needed to
test it, so this gets straightforward unit coverage.
"""

from typing import ClassVar
from unittest import mock

import pytest

from pynetworkintel.devops import ComplianceMapper, SIEMIntegrator
from pynetworkintel.devops.cicd_scanner import CICDPipelineScanner
from pynetworkintel.devops.iac_validator import IaCValidator


class TestCICDPipelineScanner:
    def test_detects_unpinned_action(self):
        scanner = CICDPipelineScanner()
        workflow = """
        jobs:
          build:
            steps:
              - uses: actions/checkout@main
        """
        result = scanner.scan_github_actions(workflow)
        assert any(i["type"] == "unpinned_action" for i in result["issues"])

    def test_detects_missing_permissions(self):
        scanner = CICDPipelineScanner()
        workflow = "jobs:\n  build:\n    steps:\n      - run: echo hi\n"
        result = scanner.scan_github_actions(workflow)
        assert any(i["type"] == "overly_permissive" for i in result["issues"])

    def test_clean_workflow_flags_fewer_issues(self):
        scanner = CICDPipelineScanner()
        workflow = """
        permissions:
          contents: read
        jobs:
          build:
            steps:
              - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
        """
        result = scanner.scan_github_actions(workflow)
        assert not any(i["type"] == "overly_permissive" for i in result["issues"])
        assert not any(i["type"] == "unpinned_action" for i in result["issues"])

    def test_result_shape(self):
        scanner = CICDPipelineScanner()
        result = scanner.scan_github_actions("jobs: {}")
        assert set(result.keys()) == {"workflow", "total_issues", "issues", "recommendations"}
        assert result["total_issues"] == len(result["issues"])


class TestIaCValidator:
    def test_detects_hardcoded_password(self):
        validator = IaCValidator()
        tf = 'resource "aws_db_instance" "default" {\n  password = "hunter2"\n}\n'
        result = validator.validate_terraform(tf)
        assert any(i["type"] == "hardcoded_secret" for i in result["issues"])

    def test_detects_public_s3_bucket(self):
        validator = IaCValidator()
        tf = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
        result = validator.validate_terraform(tf)
        assert any(i["type"] == "public_bucket" for i in result["issues"])

    def test_detects_open_security_group(self):
        validator = IaCValidator()
        tf = 'ingress {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
        result = validator.validate_terraform(tf)
        assert any(i["type"] == "overly_permissive_sg" for i in result["issues"])

    def test_clean_config_has_no_findings_of_those_types(self):
        validator = IaCValidator()
        tf = 'resource "aws_instance" "web" {\n  instance_type = "t3.micro"\n}\n'
        result = validator.validate_terraform(tf)
        flagged_types = {i["type"] for i in result["issues"]}
        assert "hardcoded_secret" not in flagged_types
        assert "public_bucket" not in flagged_types


# --------------------------------------------------------------------------
# Broader coverage (2026-12-13), including regressions for the fixes made in
# the same pass. No network: SIEM sends patch requests.post.
# --------------------------------------------------------------------------
SHA = "8f4b7f84864484a7bf31766abe9204da3cbe65b3"


def _types(result):
    return {i["type"] for i in result["issues"]}


class TestGitHubActionsScanner:
    def test_login_and_changelog_are_not_secret_leaks(self):
        """Regression: 'echo|print|log' alternation matched any 'log'."""
        wf = f"permissions: {{}}\nsteps:\n  - run: docker login\n  - run: cat CHANGELOG.md\n  - uses: a/b@{SHA}\n"
        assert _types(CICDPipelineScanner().scan_github_actions(wf)) == set()

    def test_echoed_secret_is_reported_with_line(self):
        wf = "permissions: {}\nsteps:\n  - run: echo ${{ secrets.TOKEN }}\n"
        issue = next(
            i
            for i in CICDPipelineScanner().scan_github_actions(wf)["issues"]
            if i["type"] == "secret_exposure"
        )
        assert issue["line"] == 3

    @pytest.mark.parametrize(
        "expr",
        [
            "github.event.pull_request.title",
            "github.event.issue.body",
            "github.event.comment.body",
            "github.head_ref",
            "github.event.head_commit.message",
            "github.event.pull_request.head.ref",
        ],
    )
    def test_untrusted_contexts_flag_injection(self, expr):
        wf = f'permissions: {{}}\nsteps:\n  - run: echo "${{{{ {expr} }}}}"\n'
        assert "command_injection" in _types(CICDPipelineScanner().scan_github_actions(wf))

    def test_trusted_context_is_not_injection(self):
        wf = "permissions: {}\nsteps:\n  - run: echo ${{ github.sha }}\n"
        assert "command_injection" not in _types(CICDPipelineScanner().scan_github_actions(wf))

    def test_tag_and_branch_refs_are_unpinned_local_and_docker_are_not(self):
        wf = (
            "permissions: {}\nsteps:\n"
            "  - uses: actions/checkout@v4\n"
            "  - uses: 'actions/setup-python@master'\n"
            f"  - uses: actions/cache@{SHA}\n"
            "  - uses: ./.github/actions/local\n"
            "  - uses: docker://alpine:3\n"
        )
        issue = next(
            i
            for i in CICDPipelineScanner().scan_github_actions(wf)["issues"]
            if i["type"] == "unpinned_action"
        )
        assert issue["actions"] == ["actions/checkout@v4", "actions/setup-python@master"]


class TestGitLabAndJenkinsScanners:
    def test_gitlab_all_findings(self):
        ci = (
            "build:\n  script: make\n  artifacts:\n    expose_as_env_vars: true\n"
            "    paths:\n      - dist/\n      - .env\n"
        )
        assert _types(CICDPipelineScanner().scan_gitlab_ci(ci)) == {
            "exposed_variables",
            "sensitive_artifacts",
            "no_environment_protection",
        }

    @pytest.mark.parametrize(
        "env", ["  environment: production\n", "  environment:\n    name: production\n"]
    )
    def test_gitlab_clean(self, env):
        ci = f"deploy:\n  script: ./deploy\n{env}  artifacts:\n    paths:\n      - dist/\n"
        result = CICDPipelineScanner().scan_gitlab_ci(ci)
        assert result["total_issues"] == 0
        assert result["pipeline"] == "GitLab CI"

    def test_gitlab_credentials_outside_artifacts_is_not_flagged(self):
        ci = "deploy:\n  environment: prod\n  script: ./use-credentials.sh\n"
        assert "sensitive_artifacts" not in _types(CICDPipelineScanner().scan_gitlab_ci(ci))

    def test_jenkins_findings(self):
        jf = (
            'def password = "hunter2"\n'
            'sh "deploy --branch ${params.BRANCH}"\n'
            "git credentialsId: 'gh', url: 'x'\n"
        )
        assert _types(CICDPipelineScanner().scan_jenkins_pipeline(jf)) == {
            "hardcoded_credentials",
            "build_variable_injection",
            "missing_credential_binding",
        }

    def test_jenkins_environment_credentials_helper_counts_as_binding(self):
        """Regression: credentials('id') was reported as a missing binding."""
        jf = "environment {\n  TOKEN = credentials('api-token')\n}\nsh 'deploy --token $TOKEN'\n"
        assert CICDPipelineScanner().scan_jenkins_pipeline(jf)["total_issues"] == 0

    def test_jenkins_interpolated_variable_password_is_not_hardcoded(self):
        jf = 'withCredentials([]) {\n  password = "${env.PW}"\n}\n'
        assert "hardcoded_credentials" not in _types(
            CICDPipelineScanner().scan_jenkins_pipeline(jf)
        )


class TestSupplyChain:
    def test_pinning_and_images(self):
        out = CICDPipelineScanner().detect_supply_chain_risks(
            {
                "dependencies": [
                    "requests==2.32.3",
                    "left-pad@1.3.0",
                    "pkg --hash=sha256:abc",
                    f"git+https://x/y@{SHA}",
                    "flask",
                    "numpy>=1.26",
                ],
                "container_images": [
                    "python:3.12",
                    "docker.io/library/nginx@sha256:" + "a" * 64,
                    "gcr.io/distroless/static",
                    "randomuser/miner:latest",
                ],
            }
        )
        unpinned = [r["dependency"] for r in out["risks"] if r["type"] == "unpinned_dependency"]
        assert unpinned == ["flask", "numpy>=1.26"]
        untrusted = [r["image"] for r in out["risks"] if r["type"] == "untrusted_image"]
        assert untrusted == ["randomuser/miner:latest"]
        undigested = [r["image"] for r in out["risks"] if r["type"] == "unpinned_image"]
        assert len(undigested) == 3
        assert out["supply_chain_risks"] == len(out["risks"])

    def test_official_image_rules(self):
        official = CICDPipelineScanner._is_official_image
        assert official("library/redis")
        assert official("mcr.microsoft.com/dotnet/runtime")
        assert not official("evil.io.attacker/gcr.io/distroless/x")

    def test_static_recommendations(self):
        assert len(CICDPipelineScanner().generate_hardening_recommendations()) == 10


class TestComplianceMapper:
    FINDINGS: ClassVar[list[dict[str, str]]] = [
        {"type": "unencrypted_db", "severity": "high", "description": "a"},
        {"type": "default_credentials", "severity": "critical", "description": "b"},
        {"type": "access_control_gap", "severity": "medium", "description": "c"},
        {"type": "audit_logging_off", "severity": "low", "description": "d"},
        {"type": "vulnerability", "severity": "high", "description": "e"},
        {"type": "inventory_unknown", "severity": "low", "description": "f"},
        {"type": "authentication_weak", "severity": "low", "description": "g"},
    ]

    def test_pci(self):
        m = ComplianceMapper()
        assert m.map_to_pci_dss(self.FINDINGS[0])[0]["status"] == "non_compliant"
        assert m.map_to_pci_dss({"type": "unencrypted", "severity": "low"})[0]["status"] == (
            "needs_review"
        )
        assert [x["requirement"] for x in m.map_to_pci_dss(self.FINDINGS[1])] == [
            "PCI-DSS 2.1",
            "PCI-DSS 8.1",
        ]
        assert m.map_to_pci_dss(self.FINDINGS[2])[0]["status"] == "needs_review"
        assert m.map_to_pci_dss({"type": "permission", "severity": "high"})[0]["status"] == (
            "non_compliant"
        )

    def test_hipaa_iso_cis(self):
        m = ComplianceMapper()
        hipaa = [r["requirement"] for f in self.FINDINGS for r in m.map_to_hipaa(f)]
        assert hipaa == [
            "HIPAA 164.312(a)(2)(i)",
            "HIPAA 164.308(a)(4)(i)",
            "HIPAA 164.312(b)",
            "HIPAA 164.308(a)(5)(ii)(B)",
        ]
        assert m.map_to_hipaa({"type": "access_control", "severity": "high"})[0]["status"] == (
            "non_compliant"
        )
        iso = [r["requirement"] for f in self.FINDINGS for r in m.map_to_iso27001(f)]
        assert iso == [
            "ISO 27001 A.10.1.1",
            "ISO 27001 A.9.1.1",
            "ISO 27001 A.12.6.1",
            "ISO 27001 A.9.1.1",
        ]
        assert m.map_to_iso27001({"type": "patch", "severity": "high"})
        assert m.map_to_iso27001({"type": "authentication", "severity": "critical"})[0][
            "status"
        ] == ("non_compliant")
        cis = [r["control"] for f in self.FINDINGS for r in m.map_to_cis_controls(f)]
        assert cis == ["CIS 5", "CIS 7", "CIS 1", "CIS 5"]

    def test_cis_report_no_longer_raises(self):
        """Regression: needs_action was missing from the tally -> KeyError."""
        report = ComplianceMapper().generate_compliance_report(self.FINDINGS, "CIS")
        assert report["status_breakdown"]["needs_action"] == 4
        assert report["recommendations"][0] == "Maintain inventory of authorized assets"

    @pytest.mark.parametrize(
        ("name", "first_rec"),
        [
            ("PCI-DSS", "Implement encryption for data in transit and at rest"),
            ("pci dss", "Implement encryption for data in transit and at rest"),
            ("HIPAA", "Implement HIPAA-compliant encryption"),
            ("ISO 27001", "Establish information security governance"),
            ("iso27001", "Establish information security governance"),
            ("SOX", "Review framework requirements"),
        ],
    )
    def test_framework_names_resolve(self, name, first_rec):
        """Regression: "PCI-DSS".lower() never matched the "pci_dss" key."""
        report = ComplianceMapper().generate_compliance_report(self.FINDINGS, name)
        assert report["recommendations"][0] == first_rec
        if name == "SOX":
            assert report["total_mapped_findings"] == 0
            assert report["compliance_percentage"] == 0
        else:
            assert report["total_mapped_findings"] > 0

    def test_remediation_timeline(self):
        t = ComplianceMapper().get_remediation_timeline(self.FINDINGS)
        assert t["immediate_30_days"]["critical_findings"] == 1
        assert t["short_term_90_days"]["high_findings"] == 2
        assert t["medium_term_6_months"]["medium_findings"] == 1


class TestIaCValidatorExtended:
    def test_terraform_all_findings_and_score(self):
        tf = (
            'resource "aws_db_instance" "d" { password = "hunter2" }\n'
            'resource "aws_s3_bucket" "b" { acl = "public-read"\n mfa_delete = false }\n'
            'resource "aws_ebs_volume" "v" { encrypted = false }\n'
            'resource "aws_security_group" "sg" {\n  ingress {\n    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]\n  }\n}\n'
        )
        result = IaCValidator().validate_terraform(tf)
        assert _types(result) == {
            "hardcoded_secret",
            "public_bucket",
            "unencrypted_storage",
            "overly_permissive_sg",
            "missing_mfa",
        }
        assert result["compliance_score"] == 50

    def test_terraform_egress_and_variables_are_not_findings(self):
        tf = (
            'resource "aws_db_instance" "d" { password = var.db_password }\n'
            'resource "aws_db_instance" "e" { password = "${var.pw}" }\n'
            'resource "aws_security_group" "sg" {\n  egress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
        )
        assert IaCValidator().validate_terraform(tf)["total_issues"] == 0

    def test_terraform_sg_rule_resource_and_ipv6(self):
        tf = (
            'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n'
            '  ipv6_cidr_blocks = ["::/0"]\n}\n'
            'resource "aws_security_group_rule" "out" {\n  type = "egress"\n'
            '  cidr_blocks = ["0.0.0.0/0"]\n}\n'
        )
        assert _types(IaCValidator().validate_terraform(tf)) == {"overly_permissive_sg"}

    def test_cloudformation_yaml_with_intrinsics(self):
        """Regression: !Ref/!Sub made safe_load reject real templates."""
        cf = """
Resources:
  Db:
    Type: AWS::RDS::DBInstance
    Properties:
      MasterUserPassword: !Ref DbPassword
      DBName: !Sub "${AWS::StackName}-db"
      AllocatedStorage: !GetAtt [Thing, Size]
  ClusterMember:
    Type: AWS::RDS::DBInstance
    Properties:
      DBClusterIdentifier: !Ref Cluster
  Cluster:
    Type: AWS::RDS::DBCluster
    Properties:
      StorageEncrypted: true
  Subnets:
    Type: AWS::RDS::DBSubnetGroup
    Properties: {}
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      PublicAccessBlockConfiguration:
        BlockPublicAcls: false
  Sg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - CidrIp: 0.0.0.0/0
        - CidrIpv6: "::/0"
        - CidrIp: 10.0.0.0/8
  Extra:
    Type: AWS::EC2::SecurityGroupIngress
    Properties:
      CidrIp: 0.0.0.0/0
"""
        result = IaCValidator().validate_cloudformation(cf)
        by_type = {}
        for issue in result["issues"]:
            by_type.setdefault(issue["type"], []).append(issue["resource"])
        assert by_type == {
            "unencrypted_database": ["Db"],
            "public_s3_bucket": ["Bucket"],
            "overly_permissive_sg": ["Sg", "Sg", "Extra"],
        }

    def test_cloudformation_json_and_errors(self):
        v = IaCValidator()
        cf = '  {"Resources": {"C": {"Type": "AWS::RDS::DBCluster", "Properties": {}}}}'
        assert _types(v.validate_cloudformation(cf)) == {"unencrypted_database"}
        assert "error" in v.validate_cloudformation("{not json")
        assert "error" in v.validate_cloudformation("- just\n- a list\n")
        assert v.validate_cloudformation("Description: empty\n")["total_issues"] == 0

    def test_kubernetes_workloads_are_checked_not_just_pods(self):
        """Regression: only kind: Pod was inspected."""
        manifests = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      initContainers:
        - name: init
          securityContext: {readOnlyRootFilesystem: true}
          resources: {limits: {cpu: 1}}
      containers:
        - name: app
          securityContext: {privileged: true}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              securityContext: {readOnlyRootFilesystem: true}
              resources: {limits: {cpu: 1}}
---
kind: Pod
metadata: {name: bare}
spec:
  containers:
    - name: c
      securityContext: {readOnlyRootFilesystem: true}
      resources: {limits: {memory: 1Gi}}
---
kind: Service
metadata: {name: svc}
"""
        result = IaCValidator().validate_kubernetes_manifests(manifests)
        found = sorted((i["type"], i["resource"]) for i in result["issues"])
        assert found == [
            ("missing_network_policy", "nightly"),
            ("missing_network_policy", "web"),
            ("no_resource_limits", "app"),
            ("privileged_container", "web"),
            ("writable_filesystem", "app"),
        ]

    def test_kubernetes_network_policy_in_same_file_suppresses(self):
        manifests = (
            "kind: StatefulSet\nmetadata: {name: db}\nspec: {template: {spec: {containers: []}}}\n"
            '---\nkind: "NetworkPolicy"\nmetadata: {name: np}\n'
        )
        assert IaCValidator().validate_kubernetes_manifests(manifests)["total_issues"] == 0
        assert "error" in IaCValidator().validate_kubernetes_manifests("a: [unclosed")

    def test_docker_compose(self):
        compose = """
services:
  web:
    privileged: true
    ports:
      - "8080:80"
      - "127.0.0.1:9000:9000"
      - 443
      - {target: 80, published: 8081}
      - {target: 81, published: 8082, host_ip: 127.0.0.1}
    environment:
      DB_PASSWORD: hunter2
      API_TOKEN: ${API_TOKEN}
      SECRET_KEY:
      KEYCLOAK_URL: http://kc
  worker:
    environment:
      - AWS_SECRET_ACCESS_KEY=abc
      - GITHUB_TOKEN=${GITHUB_TOKEN:-}
      - PRIVATE_KEY
"""
        result = IaCValidator().validate_docker_compose(compose)
        ports = [i["port"] for i in result["issues"] if i["type"] == "public_port_binding"]
        assert ports == ["8080:80", 443, {"target": 80, "published": 8081}]
        secrets = [i["variable"] for i in result["issues"] if i["type"] == "hardcoded_secret"]
        assert secrets == ["DB_PASSWORD", "AWS_SECRET_ACCESS_KEY"]
        assert "privileged_container" in _types(result)

    def test_docker_compose_errors(self):
        v = IaCValidator()
        assert "error" in v.validate_docker_compose("services: [unclosed")
        assert "error" in v.validate_docker_compose("")
        assert v.validate_docker_compose("services:\n")["total_issues"] == 0

    def test_remediation_plan(self):
        plan = IaCValidator().generate_remediation_plan(
            {
                "issues": [
                    {"severity": "critical"},
                    {"severity": "high"},
                    {"severity": "high"},
                    {"severity": "medium"},
                    {"severity": "low"},
                ]
            }
        )
        assert [(p["priority"], p["count"]) for p in plan] == [(1, 1), (2, 2), (3, 1)]
        assert IaCValidator().generate_remediation_plan({}) == []


class TestSIEMIntegrator:
    def _post(self, status=200):
        return mock.patch("requests.post", return_value=mock.Mock(status_code=status))

    def test_splunk_payload_and_auth(self):
        siem = SIEMIntegrator("Splunk", "https://splunk:8088", {"hec_token": "t"})
        with self._post() as post:
            assert siem.send_vulnerability_alert("dev1", {"severity": "high", "cve_id": "CVE-1"})
        url = post.call_args.args[0]
        kwargs = post.call_args.kwargs
        assert url == "https://splunk:8088/services/collector"
        assert kwargs["headers"]["Authorization"] == "Splunk t"
        event = kwargs["json"]["event"]["event"]
        assert (event["event_type"], event["cve_id"]) == ("vulnerability_detected", "CVE-1")
        assert event["timestamp"].endswith("+00:00")

    def test_splunk_enterprise_alias_and_failure_status(self):
        siem = SIEMIntegrator("splunk_enterprise", "https://s", {"hec_token": "t"})
        with self._post(403):
            assert siem.send_change_alert("d", {"type": "new_port"}) is False

    def test_elk_with_basic_auth(self):
        siem = SIEMIntegrator("elk", "https://es:9200", {"username": "u", "password": "p"})
        with self._post(201) as post:
            assert siem.send_anomaly_alert("d", {"type": "port_scan", "score": 0.9})
        assert post.call_args.args[0].startswith("https://es:9200/pynetworkintel-")
        assert post.call_args.kwargs["headers"]["Authorization"] == "Basic dTpw"

    def test_elk_without_auth(self):
        siem = SIEMIntegrator("elk", "https://es", {})
        with self._post(200) as post:
            assert siem.send_scan_results({"x": 1})
        assert "Authorization" not in post.call_args.kwargs["headers"]

    @pytest.mark.parametrize(
        ("endpoint", "url"),
        [
            ("", "https://http-intake.logs.datadoghq.com/api/v2/logs"),
            (
                "https://http-intake.logs.datadoghq.eu/",
                "https://http-intake.logs.datadoghq.eu/api/v2/logs",
            ),
        ],
    )
    def test_datadog_v2_site_aware(self, endpoint, url):
        siem = SIEMIntegrator("datadog", endpoint, {"api_key": "k"})
        with self._post(202) as post:
            assert siem.send_scan_results({"x": 1})
        assert post.call_args.args[0] == url
        assert post.call_args.kwargs["headers"]["DD-API-KEY"] == "k"
        assert post.call_args.kwargs["json"][0]["ddsource"] == "pynetworkintel"

    def test_network_errors_return_false(self):
        for kind in ("splunk", "elk", "datadog"):
            siem = SIEMIntegrator(kind, "https://x", {"hec_token": "t", "api_key": "k"})
            with mock.patch("requests.post", side_effect=OSError("down")):
                assert siem.send_scan_results({}) is False

    def test_unknown_siem_and_formatter_failure(self):
        assert SIEMIntegrator("qradar", "https://x", {}).send_scan_results({}) is False
        siem = SIEMIntegrator("splunk", "https://x", {})
        with (
            mock.patch.object(SIEMIntegrator, "_format_for_siem", side_effect=ValueError),
            pytest.raises(ValueError),
        ):
            siem.send_scan_results({})
        with mock.patch.object(siem, "_send_to_splunk", side_effect=RuntimeError("boom")):
            assert siem.send_scan_results({}) is False

    def test_integration_status_is_honest(self):
        """Regression: always claimed "connected" without contacting anything."""
        ok = SIEMIntegrator("splunk", "https://s", {"hec_token": "t"}).get_integration_status()
        assert ok == {"status": "configured", "siem": "Splunk", "verified": False}
        bad = SIEMIntegrator("datadog", "", {}).get_integration_status()
        assert (bad["status"], bad["missing"]) == ("misconfigured", ["api_key"])
        elk = SIEMIntegrator("elk", "", {}).get_integration_status()
        assert elk["missing"] == ["endpoint"]
        assert SIEMIntegrator("qradar", "x", {}).get_integration_status()["status"] == (
            "unsupported"
        )
