"""Basic coverage for the kubernetes/ module.

The `kubernetes` python client is lazy-imported and typically not installed
in this test environment, so these tests focus on the graceful-degradation
behavior (no client -> empty results, not a crash) rather than live cluster
calls.
"""

import sys
import types
from types import SimpleNamespace as NS
from unittest import mock

import pytest

from pynetworkintel.kubernetes import KubernetesDiscovery, NetworkPolicyAnalyzer
from pynetworkintel.kubernetes import _client as kclient
from pynetworkintel.kubernetes.discovery import K8sResource
from pynetworkintel.kubernetes.rbac import RBACAnalyzer
from pynetworkintel.kubernetes.security import ContainerSecurityAnalyzer


class TestK8sResource:
    def test_defaults_are_independent_dicts(self):
        a = K8sResource(
            resource_id="a", resource_type="pod", namespace="default", name="a", state="Running"
        )
        b = K8sResource(
            resource_id="b", resource_type="pod", namespace="default", name="b", state="Running"
        )
        a.labels["app"] = "foo"
        assert b.labels == {}

    def test_to_dict(self):
        res = K8sResource(
            resource_id="a", resource_type="pod", namespace="default", name="a", state="Running"
        )
        data = res.to_dict()
        assert data["resource_id"] == "a"
        assert data["namespace"] == "default"


class TestRBACAnalyzerWithoutClient:
    def test_analyze_roles_returns_empty_without_k8s_client(self):
        analyzer = RBACAnalyzer()
        # Without a real cluster/kubeconfig, this must degrade gracefully
        # rather than raising.
        assert analyzer.analyze_roles() == []


class TestContainerSecurityAnalyzerWithoutClient:
    def test_analyze_pod_security_returns_empty_without_k8s_client(self):
        analyzer = ContainerSecurityAnalyzer()
        assert analyzer.analyze_pod_security() == []


# --------------------------------------------------------------------------
# Broader coverage (2026-12-13) against a stub `kubernetes` package. Objects
# mimic the client's snake_case models with SimpleNamespace.
# --------------------------------------------------------------------------


def L(*items):  # a V1*List
    return NS(items=list(items))


def meta(name, namespace=None, **kw):
    return NS(name=name, namespace=namespace, labels=kw.get("labels"), annotations=None)


def container(name, image="repo/app:1.0", sc=None, limits=None):
    return NS(name=name, image=image, security_context=sc, resources=NS(limits=limits))


def pod(name, ns="default", containers=(), init=(), pod_sc=None):
    return NS(
        metadata=meta(name, ns),
        spec=NS(
            containers=list(containers),
            init_containers=list(init),
            security_context=pod_sc,
            node_name="n1",
        ),
        status=NS(phase="Running", pod_ip="10.1.0.5", container_statuses=[NS(restart_count=2)]),
    )


class Cluster:
    """Data the stub APIs serve; tests fill it in."""

    def __init__(self):
        self.pods, self.namespaces, self.policies = [], [], []
        self.roles, self.cluster_roles, self.bindings, self.cluster_bindings = [], [], [], []
        self.fail = set()
        self.api_clients = []

    def api(self, method, *items):
        if method in self.fail:
            raise RuntimeError(f"{method} failed")
        return L(*items)


@pytest.fixture
def k8s(monkeypatch):
    cluster = Cluster()

    def api_class(methods):
        class Api:
            def __init__(self, api_client=None):
                cluster.api_clients.append(api_client)

        for name, getter in methods.items():
            setattr(
                Api,
                name,
                (lambda g, n: lambda self, *a: cluster.api(n, *g(cluster, *a)))(getter, name),
            )
        return Api

    def ns_filter(items, ns=None):
        return [i for i in items if ns is None or i.metadata.namespace == ns]

    client = types.ModuleType("kubernetes.client")
    client.CoreV1Api = api_class(
        {
            "list_pod_for_all_namespaces": lambda c: c.pods,
            "list_namespaced_pod": lambda c, ns: ns_filter(c.pods, ns),
            "list_namespace": lambda c: c.namespaces,
            "list_node": lambda c: c.nodes,
            "list_service_for_all_namespaces": lambda c: c.services,
            "list_namespaced_service": lambda c, ns: ns_filter(c.services, ns),
            "list_secret_for_all_namespaces": lambda c: c.secrets,
            "list_namespaced_secret": lambda c, ns: ns_filter(c.secrets, ns),
        }
    )
    client.AppsV1Api = api_class(
        {
            "list_deployment_for_all_namespaces": lambda c: c.deployments,
            "list_namespaced_deployment": lambda c, ns: ns_filter(c.deployments, ns),
        }
    )
    client.BatchV1Api = api_class({})
    client.VersionApi = api_class({})
    client.VersionApi.get_code = lambda self: (
        cluster.api("get_code")
        and NS(git_version="v1.31.0", git_commit="abc", platform="linux/arm64")
    )
    client.RbacAuthorizationV1Api = api_class(
        {
            "list_role_for_all_namespaces": lambda c: c.roles,
            "list_namespaced_role": lambda c, ns: ns_filter(c.roles, ns),
            "list_cluster_role": lambda c: c.cluster_roles,
            "list_role_binding_for_all_namespaces": lambda c: c.bindings,
            "list_namespaced_role_binding": lambda c, ns: ns_filter(c.bindings, ns),
            "list_cluster_role_binding": lambda c: c.cluster_bindings,
        }
    )
    client.NetworkingV1Api = api_class(
        {
            "list_network_policy_for_all_namespaces": lambda c: c.policies,
            "list_namespaced_network_policy": lambda c, ns: ns_filter(c.policies, ns),
        }
    )
    client.Configuration = lambda: NS(kind="configuration")
    client.ApiClient = lambda configuration=None: NS(kind="in-cluster", configuration=configuration)

    config = types.ModuleType("kubernetes.config")
    config.calls = []

    def new_client_from_config(config_file=None, context=None):
        config.calls.append(("kubeconfig", config_file, context))
        if "kubeconfig" in cluster.fail:
            raise OSError("no kubeconfig")
        return NS(kind="kubeconfig", file=config_file, context=context)

    def load_incluster_config(client_configuration=None):
        config.calls.append(("incluster",))
        if "incluster" in cluster.fail:
            raise RuntimeError("not in a pod")
        client_configuration.host = "https://kubernetes.default.svc"

    config.new_client_from_config = new_client_from_config
    config.load_incluster_config = load_incluster_config

    pkg = types.ModuleType("kubernetes")
    pkg.client, pkg.config = client, config
    for name, mod in (
        ("kubernetes", pkg),
        ("kubernetes.client", client),
        ("kubernetes.config", config),
    ):
        monkeypatch.setitem(sys.modules, name, mod)
    cluster.config = config
    cluster.nodes = cluster.services = cluster.deployments = cluster.secrets = []
    return cluster


def rule(resources=(), verbs=(), groups=None):
    return NS(api_groups=groups, resources=list(resources), verbs=list(verbs), resource_names=None)


def binding(name, role, kind, subjects, ns=None):
    return NS(
        metadata=meta(name, ns),
        role_ref=NS(name=role, kind=kind),
        subjects=[NS(kind=k, name=n, namespace=sns) for k, n, sns in subjects],
    )


class TestClientLoading:
    def test_analyzers_load_kubeconfig_themselves(self, k8s):
        """Regression: only KubernetesDiscovery loaded a kubeconfig."""
        k8s.roles = [NS(metadata=meta("r", "default"), rules=[rule(["pods"], ["get"])])]
        analyzer = RBACAnalyzer(config_path="/tmp/kc", context="prod")
        assert analyzer.analyze_roles()[0]["name"] == "r"
        assert k8s.config.calls == [("kubeconfig", "/tmp/kc", "prod")]
        assert analyzer.api_client.kind == "kubeconfig"
        assert k8s.api_clients[-1] is analyzer.api_client

    def test_in_cluster_fallback(self, k8s):
        k8s.fail = {"kubeconfig"}
        api = kclient.load_api_client()
        assert api.kind == "in-cluster"
        assert api.configuration.host == "https://kubernetes.default.svc"

    def test_explicit_kubeconfig_failure_does_not_fall_back(self, k8s):
        k8s.fail = {"kubeconfig"}
        with pytest.raises(OSError):
            kclient.load_api_client(config_path="/missing")
        assert ("incluster",) not in k8s.config.calls

    def test_no_config_at_all_reports_kubeconfig_error(self, k8s):
        k8s.fail = {"kubeconfig", "incluster"}
        with pytest.raises(OSError, match="no kubeconfig"):
            kclient.load_api_client()
        assert ContainerSecurityAnalyzer().analyze_pod_security() == []

    def test_shared_api_client_skips_loading(self, k8s):
        shared = NS(kind="shared")
        disco = KubernetesDiscovery(api_client=shared)
        assert disco.discover_namespaces() == []
        policy = NetworkPolicyAnalyzer(api_client=disco.api_client)
        assert policy.analyze_network_policies() == []
        assert k8s.config.calls == []
        assert set(map(id, k8s.api_clients)) == {id(shared)}

    def test_missing_package(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "kubernetes", None)
        assert KubernetesDiscovery().discover_pods() == []
        assert NetworkPolicyAnalyzer().get_network_policy_coverage() == {}


class TestRBAC:
    def test_roles_bindings_and_overprivileged_service_accounts(self, k8s):
        k8s.cluster_roles = [
            NS(metadata=meta("cluster-admin"), rules=[rule(["*"], ["*"], ["*"])]),
            NS(metadata=meta("view"), rules=[rule(["pods"], ["get", "list"], [""])]),
        ]
        k8s.roles = [
            NS(metadata=meta("secret-writer", "apps"), rules=[rule(["secrets"], ["create"], [""])]),
        ]
        k8s.bindings = [
            binding(
                "ci", "cluster-admin", "ClusterRole", [("ServiceAccount", "ci", "apps")], "apps"
            ),
            binding("sw", "secret-writer", "Role", [("ServiceAccount", "deployer", None)], "apps"),
            binding("viewers", "view", "ClusterRole", [("Group", "devs", None)], "apps"),
            binding("dangling", "gone", "Role", [("ServiceAccount", "x", "apps")], "apps"),
        ]
        k8s.cluster_bindings = [
            binding(
                "anon",
                "cluster-admin",
                "ClusterRole",
                [
                    ("Group", "system:unauthenticated", None),
                    ("ServiceAccount", "ops", "kube-system"),
                ],
            ),
        ]
        rbac = RBACAnalyzer()
        cluster_roles = {r["name"]: r for r in rbac.analyze_cluster_roles()}
        assert cluster_roles["cluster-admin"]["risk_level"] == "critical"
        # Regression: empty apiGroups used to be scored as "*".
        assert cluster_roles["view"]["risk_score"] == 0
        assert rbac.analyze_roles("apps")[0]["risk_score"] == 25

        found = rbac.find_overprivileged_service_accounts()
        assert [(f["namespace"], f["service_account"], f["role"]) for f in found] == [
            ("apps", "ci", "cluster-admin"),
            ("kube-system", "ops", "cluster-admin"),
        ]
        assert found[0]["scope"] == "apps" and found[1]["scope"] == "cluster"
        low = rbac.find_overprivileged_service_accounts(min_risk_level="low")
        assert ("apps", "deployer") in {(f["namespace"], f["service_account"]) for f in low}

        levels = {b["name"]: b["risk_level"] for b in rbac.analyze_role_bindings("apps")}
        assert levels == {"ci": "high", "sw": "low", "viewers": "low", "dangling": "low"}
        assert rbac.analyze_cluster_role_bindings()[0]["risk_level"] == "critical"

        summary = rbac.get_rbac_summary()
        # Regression: critical roles were not counted as high-risk.
        assert (
            summary["total_roles"],
            summary["total_cluster_roles"],
            summary["high_risk_roles"],
        ) == (1, 2, 1)

    @pytest.mark.parametrize(
        ("subjects", "role", "level"),
        [
            ([{"name": "system:anonymous"}], "view", "high"),
            ([{"name": "system:authenticated"}], "view", "high"),
            ([{"name": "default"}], "view", "medium"),
            ([{"name": "alice"}], "view", "low"),
        ],
    )
    def test_binding_risk(self, subjects, role, level):
        assert RBACAnalyzer._assess_binding_risk(subjects, role) == level

    def test_risk_levels_and_recommendations_stable(self):
        assert [RBACAnalyzer._get_risk_level(s) for s in (75, 55, 35, 5)] == [
            "critical",
            "high",
            "medium",
            "low",
        ]
        perms = [{"resources": ["*", "secrets"], "verbs": ["*"]}] * 3
        assert RBACAnalyzer._get_role_recommendations(perms) == [
            "Specify specific resources instead of wildcards",
            "Limit verbs to only what's necessary (get, list, watch, etc.)",
            "Restrict access to secrets - consider using sealed-secrets or external-secrets",
        ]

    def test_api_errors_are_contained(self, k8s):
        k8s.fail = {
            "list_role_for_all_namespaces",
            "list_cluster_role",
            "list_role_binding_for_all_namespaces",
            "list_cluster_role_binding",
        }
        rbac = RBACAnalyzer()
        assert rbac.analyze_roles() == rbac.analyze_cluster_roles() == []
        assert rbac.analyze_role_bindings() == rbac.analyze_cluster_role_bindings() == []
        assert rbac.find_overprivileged_service_accounts() == []
        assert RBACAnalyzer.__new__(RBACAnalyzer).__class__ is RBACAnalyzer


def selector(labels=None, exprs=None):
    return NS(match_labels=labels, match_expressions=exprs)


def peer(pod=None, ns=None, cidr=None, except_=None):
    return NS(
        pod_selector=selector(pod) if pod is not None else None,
        namespace_selector=selector(ns) if ns is not None else None,
        ip_block=NS(cidr=cidr, _except=except_) if cidr else None,
    )


def netpol(name, ns, types_=None, ingress=None, egress=None, pod_selector=None):
    return NS(
        metadata=meta(name, ns),
        spec=NS(
            pod_selector=pod_selector,
            policy_types=types_,
            ingress=ingress,
            egress=egress,
        ),
    )


class TestNetworkPolicy:
    def test_default_deny_is_not_permissive_and_allow_all_is(self, k8s):
        """Regression: default-deny was reported as "allows all ingress".

        Rules use the client's real ``_from``/``_except`` names (reading
        ``from_`` raised AttributeError on every real policy); "allow-all"
        keeps the duck-typed ``from_`` spelling.
        """
        port = NS(protocol=None, port=443)
        k8s.policies = [
            netpol("default-deny", "apps", ["Ingress", "Egress"], pod_selector=selector({})),
            netpol(
                "allow-all",
                "apps",
                None,
                ingress=[NS(from_=None, ports=None)],
                pod_selector=selector({}),
            ),
            netpol(
                "web",
                "apps",
                None,
                ingress=[NS(_from=[peer(pod={"app": "lb"}), peer(ns={"team": "a"})], ports=[port])],
                egress=[NS(to=[peer(cidr="0.0.0.0/0")], ports=None)],
                pod_selector=selector({"app": "web"}),
            ),
            netpol(
                "scoped",
                "apps",
                ["Egress"],
                egress=[NS(to=[peer(cidr="10.0.0.0/8", except_=["10.1.0.0/16"])], ports=[port])],
                pod_selector=selector(None, exprs=[NS()]),
            ),
        ]
        npa = NetworkPolicyAnalyzer()
        policies = {p["name"]: p for p in npa.analyze_network_policies()}
        assert policies["web"]["policy_types"] == ["Ingress", "Egress"]
        assert policies["allow-all"]["policy_types"] == ["Ingress"]
        assert policies["web"]["ingress_rules"][0]["ports"] == [{"protocol": "TCP", "port": 443}]
        assert policies["scoped"]["egress_rules"][0]["to"][0]["except"] == ["10.1.0.0/16"]

        permissive = {p["name"]: p["issues"] for p in npa.find_overly_permissive_policies()}
        assert permissive == {
            "allow-all": [
                "Policy allows ingress from any source",
                "Applies to every pod in the namespace",
            ],
            "web": ["Policy allows egress to any destination"],
        }
        assert npa.analyze_network_policies("other") == []

    def test_coverage_excludes_system_namespaces(self, k8s):
        """Regression: skipped kube-* namespaces counted as protected."""
        k8s.namespaces = [
            NS(metadata=meta(n)) for n in ("kube-system", "kube-public", "apps", "web")
        ]
        k8s.policies = [netpol("deny", "apps", ["Ingress"])]
        npa = NetworkPolicyAnalyzer()
        assert [n["namespace"] for n in npa.find_namespaces_without_policies()] == ["web"]
        cov = npa.get_network_policy_coverage()
        assert (cov["total_namespaces"], cov["protected_namespaces"]) == (2, 1)
        assert cov["coverage_percentage"] == 50.0
        assert cov["recommendation"] == "Implement network policies in all namespaces"

        k8s.namespaces = [NS(metadata=meta("apps"))]
        assert npa.get_network_policy_coverage()["recommendation"].startswith("Good coverage")
        k8s.namespaces = []
        assert npa.get_network_policy_coverage()["coverage_percentage"] == 0

    def test_errors_are_contained(self, k8s):
        k8s.namespaces = [NS(metadata=meta("apps"))]
        k8s.fail = {"list_namespaced_network_policy", "list_network_policy_for_all_namespaces"}
        npa = NetworkPolicyAnalyzer()
        assert npa.find_namespaces_without_policies() == []
        assert npa.analyze_network_policies() == []
        k8s.fail = {"list_namespace"}
        assert npa.find_namespaces_without_policies() == []
        assert npa.get_network_policy_coverage() == {}
        with mock.patch.object(npa, "analyze_network_policies", side_effect=RuntimeError):
            assert npa.find_overly_permissive_policies() == []


class TestContainerSecurity:
    def _pods(self):
        sc = lambda **kw: NS(  # noqa: E731
            privileged=kw.get("privileged"),
            run_as_user=kw.get("user"),
            run_as_non_root=kw.get("non_root"),
            read_only_root_filesystem=kw.get("ro"),
        )
        return [
            pod(
                "inherits-nonroot",
                containers=[container("app", sc=sc(ro=True), limits={"cpu": "1"})],
                pod_sc=NS(run_as_user=1000, run_as_non_root=None, fs_group=2000),
            ),
            pod(
                "enforced",
                containers=[container("app", "registry:5000/app", sc=sc(ro=True), limits={"m": 1})],
                pod_sc=NS(run_as_user=None, run_as_non_root=True, fs_group=1),
            ),
            pod(
                "override-root",
                containers=[container("app", "ubuntu:14.04", sc=sc(user=0, non_root=False))],
                init=[container("init", "busybox", sc=sc(privileged=True))],
                pod_sc=NS(run_as_user=1000, run_as_non_root=True, fs_group=None),
            ),
            pod("bare", ns="other", containers=[container("c", "nginx@sha256:" + "a" * 64)]),
        ]

    def test_effective_user_and_init_containers(self, k8s):
        """Regression: pod-level runAsUser/runAsNonRoot ignored; init containers skipped."""
        k8s.pods = self._pods()
        sec = ContainerSecurityAnalyzer()
        roots = [(r["pod"], r["container"]) for r in sec.find_containers_running_as_root()]
        # "init" sets no user but inherits the pod's runAsNonRoot: true.
        assert roots == [("override-root", "app"), ("bare", "c")]
        assert [p["container"] for p in sec.find_privileged_containers()] == ["init"]
        assert [r["pod"] for r in sec.check_resource_limits()] == ["override-root", "bare"]
        assert [r["pod"] for r in sec.check_resource_limits("other")] == ["bare"]

    def test_pod_issues_and_scores(self, k8s):
        k8s.pods = self._pods()
        issues = {p["pod_name"]: p for p in ContainerSecurityAnalyzer().analyze_pod_security()}
        assert set(issues) == {"override-root", "bare"}
        assert issues["override-root"]["issues"] == [
            "No fsGroup defined in pod security context",
            "Container app has writable root filesystem",
            "Container init has writable root filesystem",
        ]
        # 15 (missing fsGroup, a "security context" issue) + 2 x 20 writable.
        # Regression: "writable root filesystem" was scored as running as root (30).
        assert issues["override-root"]["risk_score"] == 55
        assert ContainerSecurityAnalyzer._calculate_pod_risk(["Pod runs as root"] * 5) == 100

    def test_pod_runs_as_root_issue(self):
        p = pod("r", containers=[], pod_sc=NS(run_as_user=0, fs_group=1))
        assert ContainerSecurityAnalyzer._check_pod_security(p) == ["Pod runs as root"]

    @pytest.mark.parametrize(
        ("image", "issues", "risk"),
        [
            ("registry:5000/team/app", ["Image uses 'latest' or no version tag"], "medium"),
            ("registry.example.com/app:1.2", [], "low"),
            (
                "nginx",
                [
                    "Image uses 'latest' or no version tag",
                    "Using official/public image without company registry",
                ],
                "high",
            ),
            (
                "docker.io/library/nginx:1.27",
                ["Using official/public image without company registry"],
                "medium",
            ),
            ("ghcr.io/x/y@sha256:" + "b" * 64, [], "low"),
            ("localhost/app:latest", ["Image uses 'latest' or no version tag"], "medium"),
            (
                "centos:7",
                [
                    "Using official/public image without company registry",
                    "Image uses outdated base OS",
                ],
                "high",
            ),
        ],
    )
    def test_image_checks(self, image, issues, risk):
        assert ContainerSecurityAnalyzer._check_image(image) == issues
        assert ContainerSecurityAnalyzer._assess_image_risk(image) == risk

    def test_summary_lists_pods_once(self, k8s):
        k8s.pods = self._pods()
        calls = []
        original = Cluster.api

        def counting(self, method, *items):
            calls.append(method)
            return original(self, method, *items)

        with mock.patch.object(Cluster, "api", counting):
            summary = ContainerSecurityAnalyzer().get_security_summary()
        assert calls == ["list_pod_for_all_namespaces"]
        assert summary["total_pods_analyzed"] == 4
        assert summary["pods_with_issues"] == 2
        assert summary["total_images_scanned"] == 5
        assert summary["privileged_containers"] == 1
        assert summary["root_containers"] == 2
        # privileged + root + high-risk images (ubuntu:14.04, busybox)
        assert summary["critical_issues"] == 1 + 2 + 2

    def test_errors(self, k8s):
        k8s.fail = {"list_pod_for_all_namespaces"}
        sec = ContainerSecurityAnalyzer()
        assert sec.scan_container_images() == []
        assert sec.get_security_summary()["total_pods_analyzed"] == 0


class TestDiscovery:
    def _fill(self, k8s):
        cond = lambda t, s: NS(type=t, status=s)  # noqa: E731
        k8s.nodes = [
            NS(
                metadata=meta("n1", labels={"role": "worker"}),
                status=NS(
                    addresses=[NS(type="InternalIP", address="10.0.0.1")],
                    capacity={"cpu": "4"},
                    allocatable=None,
                    node_info=NS(kernel_version="6.8"),
                    conditions=[cond("MemoryPressure", "False"), cond("Ready", "True")],
                ),
            ),
            NS(
                metadata=meta("n2"),
                status=NS(
                    addresses=None,
                    capacity=None,
                    allocatable=None,
                    node_info=None,
                    conditions=[cond("Ready", "False")],
                ),
            ),
            NS(
                metadata=meta("n3"),
                status=NS(
                    addresses=[], capacity=None, allocatable=None, node_info=None, conditions=None
                ),
            ),
            NS(
                metadata=meta("n4"),
                status=NS(
                    addresses=[],
                    capacity=None,
                    allocatable=None,
                    node_info=None,
                    conditions=[cond("DiskPressure", "False")],
                ),
            ),
        ]
        k8s.namespaces = [NS(metadata=meta("apps"), status=NS(phase="Active"))]
        k8s.pods = [pod("p1", "apps", [container("a")])]
        k8s.deployments = [
            NS(
                metadata=meta("d1", "apps"),
                spec=NS(
                    replicas=2,
                    template=NS(spec=NS(containers=[container("a", "x:1"), container("b", "y:2")])),
                ),
                status=NS(ready_replicas=2, updated_replicas=None),
            ),
            NS(
                metadata=meta("d2", "apps"),
                spec=NS(replicas=1, template=NS(spec=NS(containers=[]))),
                status=NS(ready_replicas=None, updated_replicas=None),
            ),
        ]
        k8s.services = [
            NS(
                metadata=meta("lb", "apps"),
                spec=NS(
                    type="LoadBalancer",
                    cluster_ip="10.96.0.10",
                    external_i_ps=None,
                    load_balancer_source_ranges=["1.2.3.0/24"],
                    ports=[NS(name="https", port=443, target_port=8443, protocol="TCP")],
                ),
                status=NS(
                    load_balancer=NS(
                        ingress=[
                            NS(ip="34.1.1.1", hostname=None),
                            NS(ip=None, hostname="lb.example"),
                        ]
                    )
                ),
            ),
            NS(
                metadata=meta("cip", "apps"),
                spec=NS(
                    type="ClusterIP",
                    cluster_ip="10.96.0.11",
                    external_i_ps=None,
                    load_balancer_source_ranges=None,
                    ports=None,
                ),
                status=NS(load_balancer=NS(ingress=None)),
            ),
        ]
        k8s.secrets = [
            NS(metadata=meta("s", "apps"), type="Opaque", data={"password": "c2VjcmV0"}),
            NS(metadata=meta("e", "apps"), type="Opaque", data=None),
        ]

    def test_discover_all_and_summary(self, k8s):
        self._fill(k8s)
        d = KubernetesDiscovery(context="dev")
        everything = d.discover_all()
        assert {k: len(v) for k, v in everything.items()} == {
            "namespaces": 1,
            "nodes": 4,
            "pods": 1,
            "deployments": 2,
            "services": 2,
            "secrets": 2,
        }
        nodes = {n.name: n for n in everything["nodes"]}
        assert [nodes[n].state for n in ("n1", "n2", "n3", "n4")] == [
            "ready",
            "not_ready",
            "unknown",
            "unknown",
        ]
        assert nodes["n1"].metadata["addresses"] == {"InternalIP": "10.0.0.1"}
        svc = {s.name: s.metadata for s in everything["services"]}
        # Regression: this key held loadBalancerSourceRanges.
        assert svc["lb"]["load_balancer_ingress"] == ["34.1.1.1", "lb.example"]
        assert svc["lb"]["load_balancer_source_ranges"] == ["1.2.3.0/24"]
        assert svc["cip"]["load_balancer_ingress"] == []
        dep = {x.name: x for x in everything["deployments"]}
        assert dep["d1"].metadata["images"] == ["x:1", "y:2"] and dep["d1"].state == "active"
        assert dep["d2"].metadata["image"] is None and dep["d2"].state == "inactive"
        assert everything["secrets"][0] == {
            "namespace": "apps",
            "name": "s",
            "type": "Opaque",
            "keys": ["password"],
        }
        assert everything["pods"][0].metadata["restart_count"] == 2

        # Regression: re-discovery duplicated resources in the summary.
        d.discover_pods()
        d.discover_pods("apps")
        summary = d.get_resources_summary()
        assert summary["total_resources"] == 10
        assert summary["by_type"]["pod"] == 1
        assert summary["by_namespace"] == {"apps": 5}

        assert d.get_cluster_info() == {
            "git_version": "v1.31.0",
            "git_commit": "abc",
            "platform": "linux/arm64",
        }

    def test_namespaced_variants_and_errors(self, k8s):
        self._fill(k8s)
        d = KubernetesDiscovery()
        assert len(d.discover_deployments("apps")) == 2
        assert len(d.discover_services("apps")) == 2
        assert len(d.discover_secrets("apps")) == 2
        k8s.fail = {
            "list_node",
            "list_pod_for_all_namespaces",
            "list_deployment_for_all_namespaces",
            "list_service_for_all_namespaces",
            "list_namespace",
            "list_secret_for_all_namespaces",
            "get_code",
        }
        assert all(v == [] for v in d.discover_all().values())
        assert d.get_cluster_info() == {}
