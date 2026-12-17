"""Render the operator chart and enforce its rollout contract."""

from pathlib import Path
import subprocess
import unittest

import yaml


CHART = Path(__file__).resolve().parent


class RolloutContractTest(unittest.TestCase):
    def test_homelab_permissions(self):
        output = subprocess.check_output([
            "helm", "template", "forgejo-operator", str(CHART), "--namespace", "forgejo",
            "--set", "homelabPermissions=true",
        ], text=True)
        docs = [d for d in yaml.safe_load_all(output) if d]
        for obj in docs:
            self.assertNotEqual(obj["metadata"].get("namespace"), "argocd")
            if obj["kind"] == "ClusterRole":
                for rule in obj["rules"]:
                    self.assertNotIn("secrets", rule["resources"])
                    self.assertNotIn("*/status", rule["resources"])
        watches = set()
        for role in (obj for obj in docs if obj["kind"] == "Role"):
            for rule in role["rules"]:
                if rule["resources"] != ["secrets"] or rule["verbs"] == ["create"]:
                    continue
                self.assertTrue(rule["resourceNames"])
                if "watch" in rule["verbs"]:
                    watches.update(role["metadata"]["namespace"] + "/" + name for name in rule["resourceNames"])
        deployment, = [d for d in docs if d["kind"] == "Deployment"]
        manager, = deployment["spec"]["template"]["spec"]["containers"]
        value, = [v["value"] for v in manager["env"] if v["name"] == "GPG_SECRET_WATCHES"]
        self.assertEqual(set(value.split(",")), watches)
        self.assertEqual(len(watches), 3)

    def test_rendered_rollout_contract(self):
        for replicas in (1, 2, 3):
            with self.subTest(replicas=replicas):
                output = subprocess.check_output(
                    ["helm", "template", "test", str(CHART), "--set", f"replicaCount={replicas}"],
                    text=True,
                )
                deployments = [
                    document for document in yaml.safe_load_all(output)
                    if document and document.get("kind") == "Deployment"
                ]
                self.assertEqual(len(deployments), 1)
                spec = deployments[0]["spec"]
                self.assertEqual(spec["replicas"], replicas)
                self.assertEqual(spec["strategy"], {
                    "type": "RollingUpdate",
                    "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1},
                })
                self.assertEqual(spec["minReadySeconds"], 30)
                self.assertEqual(spec["progressDeadlineSeconds"], replicas * 330 + 300)
                pod = spec["template"]["spec"]
                self.assertEqual(pod["terminationGracePeriodSeconds"], 60)
                self.assertEqual(len(pod["containers"]), 1)
                manager = pod["containers"][0]
                for probe, path in (
                    ("startupProbe", "/healthz"),
                    ("livenessProbe", "/healthz"),
                    ("readinessProbe", "/readyz"),
                ):
                    self.assertEqual(manager[probe]["httpGet"], {"path": path, "port": "health"})
                startup = manager["startupProbe"]
                self.assertEqual(startup["periodSeconds"] * startup["failureThreshold"], 300)
                self.assertEqual(manager["lifecycle"]["preStop"], {"sleep": {"seconds": 5}})
                self.assertIn({"name": "health", "containerPort": 8081}, manager["ports"])

    def test_gpg_trust_root_rbac(self):
        output = subprocess.check_output(
            ["helm", "template", "test", str(CHART), "--namespace", "operator-system"],
            text=True,
        )
        documents = [doc for doc in yaml.safe_load_all(output) if doc]
        roles = {doc["metadata"]["name"]: doc for doc in documents if doc["kind"] == "ClusterRole"}
        state_roles = []
        for name, role in roles.items():
            self.assertFalse(any(label.startswith("rbac.authorization.k8s.io/aggregate-to-")
                                 for label in role["metadata"].get("labels", {})))
            for rule in role["rules"]:
                if "forgejo.jakeschurch.com" in rule["apiGroups"]:
                    self.assertNotIn("*", rule["resources"])
                    if "forgejogpgkeystates" in rule["resources"]:
                        self.assertEqual(rule["resources"], ["forgejogpgkeystates"])
                        self.assertEqual(set(rule["verbs"]), {"get", "create", "update", "patch", "delete"})
                        state_roles.append(name)
        self.assertEqual(len(state_roles), 1)
        bindings = [doc for doc in documents if doc["kind"] == "ClusterRoleBinding"
                    and doc["roleRef"]["name"] == state_roles[0]]
        self.assertEqual(len(bindings), 1)
        accounts = [doc for doc in documents if doc["kind"] == "ServiceAccount"]
        self.assertEqual(len(accounts), 1)
        self.assertEqual(bindings[0]["subjects"], [{
            "kind": "ServiceAccount", "name": accounts[0]["metadata"]["name"], "namespace": "operator-system",
        }])
        state_crd = yaml.safe_load((CHART / "crds/forgejo.jakeschurch.com_forgejogpgkeystates.yaml").read_text())
        self.assertEqual(state_crd["spec"]["scope"], "Cluster")

    def render(self, *args):
        output = subprocess.check_output(["helm", "template", "test", str(CHART), *args], text=True)
        return [doc for doc in yaml.safe_load_all(output) if doc]

    def test_secure_metrics_rbac_and_servicemonitor_K20(self):
        for secure in ("true", "false"):
            with self.subTest(secure=secure):
                documents = self.render("--set", f"metrics.secure={secure}",
                                        "--set", "serviceMonitor.enabled=true")
                role = next(d for d in documents if d["kind"] == "ClusterRole"
                            and d["metadata"]["name"] == "forgejo-operator")
                granted = {(group, resource) for rule in role["rules"] if "create" in rule["verbs"]
                           for group in rule["apiGroups"] for resource in rule["resources"]}
                for want in (("authentication.k8s.io", "tokenreviews"),
                             ("authorization.k8s.io", "subjectaccessreviews")):
                    self.assertEqual(want in granted, secure == "true", want)
                endpoint = next(d for d in documents if d["kind"] == "ServiceMonitor")["spec"]["endpoints"][0]
                if secure == "true":
                    self.assertEqual(endpoint["scheme"], "https")
                    self.assertEqual(endpoint["bearerTokenFile"],
                                     "/var/run/secrets/kubernetes.io/serviceaccount/token")
                    self.assertEqual(endpoint["tlsConfig"], {"insecureSkipVerify": True})
                else:
                    self.assertEqual(endpoint["scheme"], "http")
                    self.assertNotIn("bearerTokenFile", endpoint)

    def test_mirror_egress_K11(self):
        def mirror_rules(*args):
            policy = next(d for d in self.render(*args) if d["kind"] == "NetworkPolicy")
            return [r for r in policy["spec"]["egress"]
                    if any("ipBlock" in peer and peer["ipBlock"]["cidr"] == "0.0.0.0/0" for peer in r["to"])]

        rules = mirror_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["ports"], [{"protocol": "TCP", "port": 443}])
        self.assertEqual(rules[0]["to"][0]["ipBlock"]["except"], [
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"])
        custom = mirror_rules("--set", "networkPolicy.mirrorEgress.ports={443,22}",
                              "--set", "networkPolicy.mirrorEgress.except={10.0.0.0/8}")
        self.assertEqual([p["port"] for p in custom[0]["ports"]], [443, 22])
        self.assertEqual(custom[0]["to"][0]["ipBlock"]["except"], ["10.0.0.0/8"])
        self.assertEqual(mirror_rules("--set", "networkPolicy.mirrorEgress.enabled=false"), [])


if __name__ == "__main__":
    unittest.main()
