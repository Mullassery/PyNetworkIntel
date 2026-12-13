"""Run the kubernetes/ analyzers over the real client's model classes.

The stub-based tests in test_kubernetes.py cannot catch attribute-name
mistakes against the real client: reading ``rule.from_`` instead of the
client's ``_from`` made every NetworkPolicy with ingress rules fail. These
tests use genuine ``kubernetes.client`` models and only patch the HTTP list
calls. Skipped unless the ``kubernetes`` extra is installed (CI installs it).
"""

from unittest import mock

import pytest

k8s = pytest.importorskip("kubernetes")
c = k8s.client
M = c.V1ObjectMeta

from pynetworkintel.kubernetes import (  # noqa: E402
    ContainerSecurityAnalyzer,
    KubernetesDiscovery,
    NetworkPolicyAnalyzer,
    RBACAnalyzer,
)


@pytest.fixture
def api():
    return c.ApiClient()


def test_network_policy_fields(api):
    policies = c.V1NetworkPolicyList(
        items=[
            c.V1NetworkPolicy(
                metadata=M(name="p", namespace="apps"),
                spec=c.V1NetworkPolicySpec(
                    pod_selector=c.V1LabelSelector(
                        match_expressions=[c.V1LabelSelectorRequirement(key="a", operator="Exists")]
                    ),
                    ingress=[
                        c.V1NetworkPolicyIngressRule(
                            _from=[
                                c.V1NetworkPolicyPeer(
                                    ip_block=c.V1IPBlock(cidr="0.0.0.0/0", _except=["10.0.0.0/8"])
                                )
                            ],
                            ports=[c.V1NetworkPolicyPort(port=443)],
                        )
                    ],
                    egress=[c.V1NetworkPolicyEgressRule(to=None)],
                ),
            )
        ]
    )
    with mock.patch.object(
        c.NetworkingV1Api, "list_network_policy_for_all_namespaces", return_value=policies
    ):
        npa = NetworkPolicyAnalyzer(api_client=api)
        (policy,) = npa.analyze_network_policies()
        assert policy["ingress_rules"][0]["from"][0]["except"] == ["10.0.0.0/8"]
        assert policy["policy_types"] == ["Ingress", "Egress"]
        assert npa.find_overly_permissive_policies()[0]["issues"] == [
            "Policy allows egress to any destination"
        ]


def test_rbac_and_security_and_services(api):
    roles = c.V1ClusterRoleList(
        items=[
            c.V1ClusterRole(
                metadata=M(name="admin"),
                rules=[c.V1PolicyRule(verbs=["*"], resources=["*"], api_groups=["*"])],
            )
        ]
    )
    crb = c.V1ClusterRoleBindingList(
        items=[
            c.V1ClusterRoleBinding(
                metadata=M(name="b"),
                role_ref=c.V1RoleRef(
                    api_group="rbac.authorization.k8s.io", kind="ClusterRole", name="admin"
                ),
                subjects=[c.RbacV1Subject(kind="ServiceAccount", name="ci", namespace="apps")],
            )
        ]
    )
    pods = c.V1PodList(
        items=[
            c.V1Pod(
                metadata=M(name="p", namespace="apps"),
                spec=c.V1PodSpec(
                    security_context=c.V1PodSecurityContext(run_as_user=1000),
                    containers=[c.V1Container(name="app", image="registry:5000/app")],
                    init_containers=[
                        c.V1Container(
                            name="init",
                            image="busybox",
                            security_context=c.V1SecurityContext(privileged=True, run_as_user=0),
                        )
                    ],
                ),
            )
        ]
    )
    svc = c.V1ServiceList(
        items=[
            c.V1Service(
                metadata=M(name="lb", namespace="apps"),
                spec=c.V1ServiceSpec(type="LoadBalancer", external_i_ps=["1.1.1.1"]),
                status=c.V1ServiceStatus(
                    load_balancer=c.V1LoadBalancerStatus(
                        ingress=[c.V1LoadBalancerIngress(hostname="lb.example")]
                    )
                ),
            )
        ]
    )
    rbac_api = c.RbacAuthorizationV1Api
    with (
        mock.patch.object(rbac_api, "list_cluster_role", return_value=roles),
        mock.patch.object(
            rbac_api, "list_role_for_all_namespaces", return_value=c.V1RoleList(items=[])
        ),
        mock.patch.object(
            rbac_api,
            "list_role_binding_for_all_namespaces",
            return_value=c.V1RoleBindingList(items=[]),
        ),
        mock.patch.object(rbac_api, "list_cluster_role_binding", return_value=crb),
        mock.patch.object(c.CoreV1Api, "list_pod_for_all_namespaces", return_value=pods),
        mock.patch.object(c.CoreV1Api, "list_service_for_all_namespaces", return_value=svc),
    ):
        found = RBACAnalyzer(api_client=api).find_overprivileged_service_accounts()
        assert [(f["service_account"], f["risk_level"]) for f in found] == [("ci", "critical")]

        sec = ContainerSecurityAnalyzer(api_client=api)
        assert [p["container"] for p in sec.find_privileged_containers()] == ["init"]
        assert [r["container"] for r in sec.find_containers_running_as_root()] == ["init"]

        (service,) = KubernetesDiscovery(api_client=api).discover_services()
        assert service.metadata["external_ips"] == ["1.1.1.1"]
        assert service.metadata["load_balancer_ingress"] == ["lb.example"]
