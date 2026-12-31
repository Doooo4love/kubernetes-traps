import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from textwrap import dedent
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from kubernetes_traps import RULES, main, scan_file, scan_text  # noqa: E402
from kubernetes_traps.cli import SEVERITIES  # noqa: E402


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def container(extra="", image="nginx:1.27", name="web"):
    """A clean-by-default container block for a Pod spec."""
    return ("    - name: %s\n"
            "      image: %s\n"
            "      resources:\n"
            "        requests: {cpu: 250m, memory: 256Mi}\n"
            "        limits: {cpu: 500m, memory: 512Mi}\n"
            "      readinessProbe:\n"
            "        httpGet: {path: /ready, port: 8080}\n"
            "      securityContext:\n"
            "        runAsNonRoot: true\n"
            "        runAsUser: 10001\n"
            "        readOnlyRootFilesystem: true\n"
            "        allowPrivilegeEscalation: false\n"
            "%s" % (name, image, extra))


def pod(containers=None, pod_extra="", labels="app: web",
        namespace="prod", name="web"):
    if containers is None:
        containers = container()
    return ("apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: %s\n"
            "  namespace: %s\n"
            "  labels: {%s}\n"
            "spec:\n"
            "  securityContext:\n"
            "    seccompProfile: {type: RuntimeDefault}\n"
            "%s"
            "  containers:\n"
            "%s" % (name, namespace, labels, pod_extra,
                    containers))


def deployment(pod_spec_extra="", spec_extra="",
               template_labels="app: web",
               selector="app: web", replicas=3):
    return ("apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: web\n"
            "  namespace: prod\n"
            "spec:\n"
            "  replicas: %d\n"
            "%s"
            "  selector:\n"
            "    matchLabels: {%s}\n"
            "  template:\n"
            "    metadata:\n"
            "      labels: {%s}\n"
            "    spec:\n"
            "%s"
            "      containers:\n"
            "        - name: web\n"
            "          image: nginx:1.27\n"
            % (replicas, spec_extra, selector,
               template_labels, pod_spec_extra))


def doc(api, kind, body, name="web", namespace="prod"):
    ns = "  namespace: %s\n" % namespace if namespace else ""
    return ("apiVersion: %s\n"
            "kind: %s\n"
            "metadata:\n"
            "  name: %s\n"
            "%s"
            "%s" % (api, kind, name, ns, body))


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


CLEAN = dedent("""\
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: web
      namespace: prod
      labels: {app: web}
    spec:
      replicas: 3
      strategy:
        type: RollingUpdate
        rollingUpdate: {maxUnavailable: 1, maxSurge: 1}
      selector:
        matchLabels: {app: web}
      template:
        metadata:
          labels: {app: web}
        spec:
          automountServiceAccountToken: false
          securityContext:
            seccompProfile: {type: RuntimeDefault}
            runAsNonRoot: true
          containers:
            - name: web
              image: nginx:1.27.3
              ports:
                - name: http
                  containerPort: 8080
              resources:
                requests: {cpu: 250m, memory: 256Mi}
                limits: {cpu: 500m, memory: 512Mi}
              readinessProbe:
                httpGet: {path: /ready, port: http}
              livenessProbe:
                httpGet: {path: /live, port: http}
              securityContext:
                runAsNonRoot: true
                runAsUser: 10001
                readOnlyRootFilesystem: true
                allowPrivilegeEscalation: false
                capabilities:
                  drop: ["ALL"]
    ---
    apiVersion: v1
    kind: Service
    metadata:
      name: web
      namespace: prod
    spec:
      type: ClusterIP
      selector: {app: web}
      ports:
        - port: 80
          targetPort: http
    ---
    apiVersion: networking.k8s.io/v1
    kind: Ingress
    metadata:
      name: web
      namespace: prod
    spec:
      tls:
        - hosts: ["www.example.com"]
          secretName: web-tls
      rules:
        - host: www.example.com
          http:
            paths:
              - path: /
                pathType: Prefix
                backend:
                  service:
                    name: web
                    port: {number: 80}
    """)


class Structure(unittest.TestCase):
    def test_missing_kind(self):
        self.assertIn("KT001", codes(
            "apiVersion: v1\nmetadata:\n  name: web\n"))

    def test_missing_api_version(self):
        self.assertIn("KT001", codes(
            "kind: Pod\nmetadata:\n  name: web\n"))

    def test_missing_name(self):
        src = doc("v1", "ConfigMap", "data: {a: b}\n", name="")
        src = src.replace("  name: \n", "")
        self.assertIn("KT001", codes(src))

    def test_tab_indentation(self):
        src = "apiVersion: v1\nkind: Pod\nmetadata:\n\tname: web\n"
        self.assertIn("KT001", codes(src))

    def test_garbage_text(self):
        self.assertIn("KT001", codes("hello world\nnot yaml\n"))

    def test_empty_file(self):
        self.assertIn("KT001", codes(""))

    def test_clean_manifest_no_findings(self):
        self.assertEqual([], codes(CLEAN))

    def test_generate_name_ok(self):
        src = ("apiVersion: v1\nkind: Pod\nmetadata:\n"
               "  generateName: web-\n  namespace: prod\n"
               "  labels: {app: web}\nspec:\n  containers:\n"
               + container())
        self.assertNotIn("KT001", codes(src))

    def test_list_kind_unwrapped(self):
        src = ("apiVersion: v1\nkind: List\nitems:\n"
               "  - apiVersion: v1\n    kind: Service\n"
               "    metadata: {name: web, namespace: prod}\n"
               "    spec:\n      type: NodePort\n")
        self.assertIn("KT020", codes(src))

    def test_kubectl_indentless_sequences(self):
        src = dedent("""\
            apiVersion: v1
            kind: Pod
            metadata:
              labels: {app: web}
              name: web
              namespace: prod
            spec:
              containers:
              - image: nginx:1.27
                name: web
                securityContext:
                  privileged: true
            """)
        self.assertIn("KT002", codes(src))

    def test_block_scalar_content_not_parsed(self):
        src = doc("v1", "ConfigMap",
                  "data:\n  script.sh: |\n"
                  "    privileged: true\n"
                  "    image: nginx:latest\n")
        found = codes(src)
        self.assertNotIn("KT002", found)
        self.assertNotIn("KT012", found)


class ContainerSecurity(unittest.TestCase):
    def test_privileged(self):
        src = pod("    - name: web\n      image: nginx:1.27\n"
                  "      securityContext:\n"
                  "        privileged: true\n")
        self.assertIn("KT002", codes(src))

    def test_privileged_false_ok(self):
        self.assertNotIn("KT002", codes(pod()))

    def test_run_as_root(self):
        src = pod(container().replace("runAsUser: 10001",
                                      "runAsUser: 0"))
        self.assertIn("KT003", codes(src))

    def test_run_as_root_pod_level(self):
        src = pod(pod_extra="").replace(
            "seccompProfile: {type: RuntimeDefault}",
            "runAsUser: 0\n    seccompProfile: "
            "{type: RuntimeDefault}")
        # container runAsUser overrides pod level
        self.assertNotIn("KT003", codes(src))

    def test_run_as_non_root_false(self):
        src = pod(container().replace("runAsNonRoot: true",
                                      "runAsNonRoot: false"))
        self.assertIn("KT004", codes(src))

    def test_run_as_non_root_true_ok(self):
        found = codes(pod())
        self.assertNotIn("KT004", found)
        self.assertNotIn("KT005", found)

    def test_missing_run_as_non_root(self):
        src = pod("    - name: web\n      image: nginx:1.27\n")
        self.assertIn("KT005", codes(src))

    def test_run_as_user_nonzero_suppresses_missing(self):
        src = pod("    - name: web\n      image: nginx:1.27\n"
                  "      securityContext: {runAsUser: 1000}\n")
        self.assertNotIn("KT005", codes(src))

    def test_allow_privilege_escalation(self):
        src = pod(container().replace(
            "allowPrivilegeEscalation: false",
            "allowPrivilegeEscalation: true"))
        self.assertIn("KT006", codes(src))

    def test_allow_privilege_escalation_false_ok(self):
        self.assertNotIn("KT006", codes(pod()))

    def test_missing_read_only_root(self):
        src = pod("    - name: web\n      image: nginx:1.27\n")
        self.assertIn("KT007", codes(src))

    def test_read_only_root_ok(self):
        self.assertNotIn("KT007", codes(pod()))

    def test_capability_all(self):
        src = pod(container(
            "        capabilities: {add: [\"ALL\"]}\n"))
        self.assertIn("KT008", codes(src))

    def test_capability_sys_admin_block_list(self):
        src = pod(container(
            "        capabilities:\n"
            "          add:\n"
            "            - SYS_ADMIN\n"))
        self.assertIn("KT008", codes(src))

    def test_capability_net_admin(self):
        src = pod(container(
            "        capabilities: {add: [NET_ADMIN]}\n"))
        findings = [f for f in scan_text(src)
                    if f.code == "KT008"]
        self.assertEqual("error", findings[0].severity)

    def test_capability_net_raw_warning(self):
        src = pod(container(
            "        capabilities: {add: [NET_RAW]}\n"))
        findings = [f for f in scan_text(src)
                    if f.code == "KT008"]
        self.assertEqual("warning", findings[0].severity)

    def test_capability_drop_all_ok(self):
        src = pod(container(
            "        capabilities: {drop: [\"ALL\"]}\n"))
        self.assertNotIn("KT008", codes(src))

    def test_seccomp_unconfined_container(self):
        src = pod(container(
            "        seccompProfile: {type: Unconfined}\n"))
        self.assertIn("KT031", codes(src))

    def test_seccomp_runtime_default_ok(self):
        found = codes(pod())
        self.assertNotIn("KT031", found)
        self.assertNotIn("KT032", found)

    def test_missing_seccomp(self):
        src = pod().replace(
            "  securityContext:\n"
            "    seccompProfile: {type: RuntimeDefault}\n", "")
        self.assertIn("KT032", codes(src))


class HostAccess(unittest.TestCase):
    def test_host_network(self):
        src = pod(pod_extra="  hostNetwork: true\n")
        self.assertIn("KT009", codes(src))

    def test_host_network_false_ok(self):
        src = pod(pod_extra="  hostNetwork: false\n")
        self.assertNotIn("KT009", codes(src))

    def test_host_pid(self):
        src = pod(pod_extra="  hostPID: true\n")
        self.assertIn("KT010", codes(src))

    def test_host_ipc(self):
        src = pod(pod_extra="  hostIPC: true\n")
        self.assertIn("KT010", codes(src))

    def test_share_process_namespace(self):
        src = pod(pod_extra="  shareProcessNamespace: true\n")
        self.assertIn("KT033", codes(src))

    def test_share_process_namespace_false_ok(self):
        src = pod(pod_extra="  shareProcessNamespace: false\n")
        self.assertNotIn("KT033", codes(src))

    def test_zero_grace_period(self):
        src = pod(pod_extra=
                  "  terminationGracePeriodSeconds: 0\n")
        self.assertIn("KT017", codes(src))

    def test_grace_period_ok(self):
        src = pod(pod_extra=
                  "  terminationGracePeriodSeconds: 30\n")
        self.assertNotIn("KT017", codes(src))

    def test_automount_token_pod(self):
        src = pod(pod_extra=
                  "  automountServiceAccountToken: true\n")
        self.assertIn("KT024", codes(src))

    def test_automount_token_false_ok(self):
        src = pod(pod_extra=
                  "  automountServiceAccountToken: false\n")
        self.assertNotIn("KT024", codes(src))

    def test_automount_token_service_account(self):
        src = doc("v1", "ServiceAccount",
                  "automountServiceAccountToken: true\n")
        self.assertIn("KT024", codes(src))

    def test_host_port(self):
        src = pod(container(
            "      ports:\n"
            "        - containerPort: 8080\n"
            "          hostPort: 8080\n"))
        self.assertIn("KT049", codes(src))

    def test_no_host_port_ok(self):
        src = pod(container(
            "      ports:\n"
            "        - containerPort: 8080\n"))
        self.assertNotIn("KT049", codes(src))

    def test_privileged_container_port(self):
        src = pod(container(
            "      ports:\n"
            "        - containerPort: 80\n"))
        self.assertIn("KT038", codes(src))

    def test_high_container_port_ok(self):
        src = pod(container(
            "      ports:\n"
            "        - containerPort: 8080\n"))
        self.assertNotIn("KT038", codes(src))


class Volumes(unittest.TestCase):
    def with_volume(self, volume, mount):
        return pod(
            container("      volumeMounts:\n" + mount),
            pod_extra="  volumes:\n" + volume)

    def test_hostpath(self):
        src = self.with_volume(
            "    - name: logs\n"
            "      hostPath: {path: /var/log/app}\n",
            "        - name: logs\n"
            "          mountPath: /logs\n")
        self.assertIn("KT011", codes(src))

    def test_hostpath_sensitive_is_error(self):
        src = self.with_volume(
            "    - name: etc\n"
            "      hostPath: {path: /etc}\n",
            "        - name: etc\n"
            "          mountPath: /host-etc\n")
        findings = [f for f in scan_text(src)
                    if f.code == "KT011"]
        self.assertEqual("error", findings[0].severity)

    def test_pvc_ok(self):
        src = self.with_volume(
            "    - name: data\n"
            "      persistentVolumeClaim: "
            "{claimName: web-data}\n",
            "        - name: data\n"
            "          mountPath: /data\n")
        found = codes(src)
        self.assertNotIn("KT011", found)
        self.assertNotIn("KT029", found)

    def test_emptydir_data(self):
        src = self.with_volume(
            "    - name: data\n"
            "      emptyDir: {}\n",
            "        - name: data\n"
            "          mountPath: /data\n")
        self.assertIn("KT029", codes(src))

    def test_emptydir_cache_ok(self):
        src = self.with_volume(
            "    - name: cache\n"
            "      emptyDir: {}\n",
            "        - name: cache\n"
            "          mountPath: /tmp/cache\n")
        self.assertNotIn("KT029", codes(src))

    def test_emptydir_uploads_by_name(self):
        src = self.with_volume(
            "    - name: uploads\n"
            "      emptyDir: {}\n",
            "        - name: uploads\n"
            "          mountPath: /srv/uploads\n")
        self.assertIn("KT029", codes(src))

    def test_configmap_subpath(self):
        src = self.with_volume(
            "    - name: config\n"
            "      configMap: {name: web-config}\n",
            "        - name: config\n"
            "          mountPath: /etc/web.conf\n"
            "          subPath: web.conf\n")
        self.assertIn("KT030", codes(src))

    def test_secret_subpath(self):
        src = self.with_volume(
            "    - name: tls\n"
            "      secret: {secretName: web-tls}\n",
            "        - name: tls\n"
            "          mountPath: /etc/tls.crt\n"
            "          subPath: tls.crt\n")
        self.assertIn("KT030", codes(src))

    def test_configmap_whole_mount_ok(self):
        src = self.with_volume(
            "    - name: config\n"
            "      configMap: {name: web-config}\n",
            "        - name: config\n"
            "          mountPath: /etc/web\n")
        self.assertNotIn("KT030", codes(src))

    def test_pvc_subpath_ok(self):
        src = self.with_volume(
            "    - name: data\n"
            "      persistentVolumeClaim: "
            "{claimName: web-data}\n",
            "        - name: data\n"
            "          mountPath: /data/web\n"
            "          subPath: web\n")
        self.assertNotIn("KT030", codes(src))

    def test_mount_without_volume(self):
        src = pod(container(
            "      volumeMounts:\n"
            "        - name: ghost\n"
            "          mountPath: /ghost\n"))
        self.assertIn("KT051", codes(src))

    def test_mount_with_volume_ok(self):
        src = self.with_volume(
            "    - name: cache\n"
            "      emptyDir: {}\n",
            "        - name: cache\n"
            "          mountPath: /tmp/cache\n")
        self.assertNotIn("KT051", codes(src))


class ImageAndResources(unittest.TestCase):
    def test_image_latest(self):
        self.assertIn("KT012", codes(
            pod(container(image="nginx:latest"))))

    def test_image_untagged(self):
        self.assertIn("KT012", codes(
            pod(container(image="nginx"))))

    def test_image_registry_with_port_untagged(self):
        self.assertIn("KT012", codes(pod(container(
            image="localhost:5000/team/web"))))

    def test_image_tagged_ok(self):
        self.assertNotIn("KT012", codes(pod()))

    def test_image_digest_ok(self):
        src = pod(container(
            image="nginx@sha256:" + "a" * 64))
        self.assertNotIn("KT012", codes(src))

    def test_image_registry_with_port_tagged_ok(self):
        src = pod(container(
            image="localhost:5000/team/web:1.2.3"))
        self.assertNotIn("KT012", codes(src))

    def test_missing_requests(self):
        src = pod("    - name: web\n      image: nginx:1.27\n")
        self.assertIn("KT013", codes(src))

    def test_partial_requests(self):
        src = pod(container().replace(
            "requests: {cpu: 250m, memory: 256Mi}",
            "requests: {cpu: 250m}"))
        self.assertIn("KT013", codes(src))

    def test_requests_ok(self):
        self.assertNotIn("KT013", codes(pod()))

    def test_missing_limits(self):
        src = pod(container().replace(
            "        limits: {cpu: 500m, memory: 512Mi}\n",
            ""))
        self.assertIn("KT014", codes(src))

    def test_limits_ok(self):
        self.assertNotIn("KT014", codes(pod()))

    def test_memory_request_exceeds_limit(self):
        src = pod(container().replace(
            "requests: {cpu: 250m, memory: 256Mi}",
            "requests: {cpu: 250m, memory: 1Gi}"))
        self.assertIn("KT015", codes(src))

    def test_cpu_request_exceeds_limit(self):
        src = pod(container().replace(
            "requests: {cpu: 250m, memory: 256Mi}",
            "requests: {cpu: 2, memory: 256Mi}"))
        self.assertIn("KT015", codes(src))

    def test_request_equals_limit_ok(self):
        src = pod(container().replace(
            "requests: {cpu: 250m, memory: 256Mi}",
            "requests: {cpu: 500m, memory: 512Mi}"))
        self.assertNotIn("KT015", codes(src))

    def test_memory_decimal_suffix(self):
        src = pod(container().replace("memory: 512Mi",
                                      "memory: 512M"))
        self.assertIn("KT046", codes(src))

    def test_memory_binary_suffix_ok(self):
        self.assertNotIn("KT046", codes(pod()))

    def test_memory_milli_suffix(self):
        src = pod(container().replace("memory: 512Mi",
                                      "memory: 512m"))
        findings = [f for f in scan_text(src)
                    if f.code == "KT046"]
        self.assertEqual("warning", findings[0].severity)

    def test_memory_no_unit(self):
        src = pod(container().replace("memory: 512Mi",
                                      "memory: 512"))
        self.assertIn("KT046", codes(src))

    def test_memory_invalid_suffix(self):
        src = pod(container().replace("memory: 512Mi",
                                      "memory: 512MB"))
        findings = [f for f in scan_text(src)
                    if f.code == "KT046"]
        self.assertEqual("error", findings[0].severity)

    def test_cpu_whole_cores_trap(self):
        src = pod(container().replace("cpu: 250m",
                                      "cpu: 500"))
        self.assertIn("KT047", codes(src))

    def test_cpu_millicores_ok(self):
        self.assertNotIn("KT047", codes(pod()))

    def test_cpu_fraction_ok(self):
        src = pod(container().replace("cpu: 250m",
                                      "cpu: 0.5"))
        self.assertNotIn("KT047", codes(src))

    def test_cpu_two_cores_ok(self):
        src = pod(container().replace("cpu: 500m",
                                      "cpu: 2"))
        self.assertNotIn("KT047", codes(src))


class ProbesAndEnv(unittest.TestCase):
    def test_identical_probes(self):
        src = pod(container(
            "      livenessProbe:\n"
            "        httpGet: {path: /ready, port: 8080}\n"))
        self.assertIn("KT016", codes(src))

    def test_identical_probes_different_timing(self):
        src = pod(container(
            "      livenessProbe:\n"
            "        httpGet: {path: /ready, port: 8080}\n"
            "        periodSeconds: 30\n"))
        self.assertIn("KT016", codes(src))

    def test_different_probes_ok(self):
        src = pod(container(
            "      livenessProbe:\n"
            "        httpGet: {path: /live, port: 8080}\n"))
        self.assertNotIn("KT016", codes(src))

    def test_no_probes(self):
        src = pod(container().replace(
            "      readinessProbe:\n"
            "        httpGet: {path: /ready, port: 8080}\n",
            ""))
        self.assertIn("KT048", codes(src))

    def test_liveness_only(self):
        src = pod(container().replace(
            "readinessProbe", "livenessProbe"))
        findings = [f for f in scan_text(src)
                    if f.code == "KT048"]
        self.assertEqual("info", findings[0].severity)

    def test_readiness_only_ok(self):
        self.assertNotIn("KT048", codes(pod()))

    def test_job_probes_not_required(self):
        src = doc("batch/v1", "Job",
                  "spec:\n"
                  "  template:\n"
                  "    metadata: {labels: {app: job}}\n"
                  "    spec:\n"
                  "      restartPolicy: Never\n"
                  "      containers:\n"
                  "        - name: job\n"
                  "          image: busybox:1.36\n")
        self.assertNotIn("KT048", codes(src))

    def test_env_plaintext_password(self):
        src = pod(container(
            "      env:\n"
            "        - name: DB_PASSWORD\n"
            "          value: hunter2\n"))
        self.assertIn("KT023", codes(src))

    def test_env_secret_key_ref_ok(self):
        src = pod(container(
            "      env:\n"
            "        - name: DB_PASSWORD\n"
            "          valueFrom:\n"
            "            secretKeyRef: "
            "{name: db, key: password}\n"))
        self.assertNotIn("KT023", codes(src))

    def test_env_plain_value_ok(self):
        src = pod(container(
            "      env:\n"
            "        - name: LOG_LEVEL\n"
            "          value: debug\n"))
        self.assertNotIn("KT023", codes(src))

    def test_env_password_file_path_ok(self):
        src = pod(container(
            "      env:\n"
            "        - name: DB_PASSWORD_FILE\n"
            "          value: /run/secrets/db-password\n"))
        self.assertNotIn("KT023", codes(src))

    def test_duplicate_env_var(self):
        src = pod(container(
            "      env:\n"
            "        - name: MODE\n"
            "          value: a\n"
            "        - name: MODE\n"
            "          value: b\n"))
        self.assertIn("KT052", codes(src))

    def test_distinct_env_vars_ok(self):
        src = pod(container(
            "      env:\n"
            "        - name: MODE\n"
            "          value: a\n"
            "        - name: LEVEL\n"
            "          value: b\n"))
        self.assertNotIn("KT052", codes(src))

    def test_configmap_plaintext_secret(self):
        src = doc("v1", "ConfigMap",
                  "data:\n  api_key: sk-live-123456\n")
        self.assertIn("KT023", codes(src))

    def test_configmap_plain_data_ok(self):
        src = doc("v1", "ConfigMap",
                  "data:\n  log_level: debug\n")
        self.assertNotIn("KT023", codes(src))

    def test_secret_string_data(self):
        src = doc("v1", "Secret",
                  "stringData:\n  password: hunter2\n")
        self.assertIn("KT023", codes(src))

    def test_secret_base64_data(self):
        src = doc("v1", "Secret",
                  "data:\n  password: aHVudGVyMg==\n")
        self.assertIn("KT023", codes(src))

    def test_secret_without_values_ok(self):
        src = doc("v1", "Secret", "type: Opaque\n")
        self.assertNotIn("KT023", codes(src))


class Workloads(unittest.TestCase):
    def test_single_replica(self):
        self.assertIn("KT018", codes(deployment(replicas=1)))

    def test_three_replicas_ok(self):
        self.assertNotIn("KT018", codes(deployment(replicas=3)))

    def test_recreate_strategy(self):
        src = deployment(spec_extra=
                         "  strategy: {type: Recreate}\n")
        self.assertIn("KT019", codes(src))

    def test_max_unavailable_100_percent(self):
        src = deployment(spec_extra=
                         "  strategy:\n"
                         "    type: RollingUpdate\n"
                         "    rollingUpdate:\n"
                         "      maxUnavailable: 100%\n")
        self.assertIn("KT019", codes(src))

    def test_max_unavailable_all_replicas(self):
        src = deployment(
            replicas=2,
            spec_extra="  strategy:\n"
                       "    rollingUpdate:\n"
                       "      maxUnavailable: 2\n")
        self.assertIn("KT019", codes(src))

    def test_rolling_update_ok(self):
        src = deployment(spec_extra=
                         "  strategy:\n"
                         "    type: RollingUpdate\n"
                         "    rollingUpdate:\n"
                         "      maxUnavailable: 1\n"
                         "      maxSurge: 1\n")
        self.assertNotIn("KT019", codes(src))

    def test_both_zero_strategy(self):
        src = deployment(spec_extra=
                         "  strategy:\n"
                         "    rollingUpdate:\n"
                         "      maxUnavailable: 0\n"
                         "      maxSurge: 0\n")
        self.assertIn("KT019", codes(src))

    def test_selector_mismatch(self):
        src = deployment(selector="app: web",
                         template_labels="app: api")
        self.assertIn("KT042", codes(src))

    def test_selector_missing_label(self):
        src = deployment(selector="app: web, tier: frontend",
                         template_labels="app: web")
        self.assertIn("KT042", codes(src))

    def test_selector_subset_ok(self):
        src = deployment(
            selector="app: web",
            template_labels="app: web, tier: frontend")
        self.assertNotIn("KT042", codes(src))

    def test_selector_missing(self):
        src = deployment().replace(
            "  selector:\n    matchLabels: {app: web}\n", "")
        self.assertIn("KT042", codes(src))

    def test_missing_app_label(self):
        src = deployment(selector="tier: frontend",
                         template_labels="tier: frontend")
        self.assertIn("KT045", codes(src))

    def test_app_kubernetes_io_name_ok(self):
        src = deployment(
            selector="app.kubernetes.io/name: web",
            template_labels="app.kubernetes.io/name: web")
        self.assertNotIn("KT045", codes(src))

    def test_deployment_restart_policy(self):
        src = deployment(pod_spec_extra=
                         "      restartPolicy: Never\n")
        self.assertIn("KT050", codes(src))

    def test_deployment_restart_always_ok(self):
        src = deployment(pod_spec_extra=
                         "      restartPolicy: Always\n")
        self.assertNotIn("KT050", codes(src))

    def test_job_restart_always(self):
        src = doc("batch/v1", "Job",
                  "spec:\n"
                  "  template:\n"
                  "    metadata: {labels: {app: job}}\n"
                  "    spec:\n"
                  "      restartPolicy: Always\n"
                  "      containers:\n"
                  "        - name: job\n"
                  "          image: busybox:1.36\n")
        self.assertIn("KT050", codes(src))

    def test_cronjob_container_checked(self):
        src = doc("batch/v1", "CronJob",
                  "spec:\n"
                  "  schedule: \"0 2 * * *\"\n"
                  "  jobTemplate:\n"
                  "    spec:\n"
                  "      template:\n"
                  "        metadata: "
                  "{labels: {app: report}}\n"
                  "        spec:\n"
                  "          restartPolicy: Never\n"
                  "          containers:\n"
                  "            - name: report\n"
                  "              image: busybox\n")
        self.assertIn("KT012", codes(src))


class ServicesAndIngress(unittest.TestCase):
    def test_nodeport(self):
        src = doc("v1", "Service",
                  "spec:\n  type: NodePort\n")
        self.assertIn("KT020", codes(src))

    def test_clusterip_ok(self):
        src = doc("v1", "Service",
                  "spec:\n  type: ClusterIP\n")
        self.assertNotIn("KT020", codes(src))

    def test_loadbalancer_not_flagged(self):
        src = doc("v1", "Service",
                  "spec:\n  type: LoadBalancer\n")
        self.assertNotIn("KT020", codes(src))

    def test_service_selector_matches_nothing(self):
        src = deployment() + "---\n" + doc(
            "v1", "Service",
            "spec:\n  selector: {app: api}\n"
            "  ports: [{port: 80}]\n", name="api")
        self.assertIn("KT043", codes(src))

    def test_service_selector_matches_ok(self):
        src = deployment() + "---\n" + doc(
            "v1", "Service",
            "spec:\n  selector: {app: web}\n"
            "  ports: [{port: 80}]\n")
        self.assertNotIn("KT043", codes(src))

    def test_service_selector_no_templates_in_file(self):
        src = doc("v1", "Service",
                  "spec:\n  selector: {app: api}\n"
                  "  ports: [{port: 80}]\n", name="api")
        self.assertNotIn("KT043", codes(src))

    def test_external_name_selector_ignored(self):
        src = deployment() + "---\n" + doc(
            "v1", "Service",
            "spec:\n  type: ExternalName\n"
            "  externalName: db.example.com\n"
            "  selector: {app: api}\n", name="db")
        self.assertNotIn("KT043", codes(src))

    def test_target_port_name_mismatch(self):
        src = CLEAN.replace("targetPort: http",
                            "targetPort: https")
        self.assertIn("KT053", codes(src))

    def test_target_port_name_ok(self):
        self.assertNotIn("KT053", codes(CLEAN))

    def test_target_port_numeric_ok(self):
        src = CLEAN.replace("targetPort: http",
                            "targetPort: 8080")
        self.assertNotIn("KT053", codes(src))

    def ingress(self, spec, annotations=""):
        return doc("networking.k8s.io/v1", "Ingress",
                   annotations + "spec:\n" + spec)

    def test_ingress_without_tls(self):
        src = self.ingress(
            "  rules:\n"
            "    - host: www.example.com\n")
        self.assertIn("KT027", codes(src))

    def test_ingress_with_tls_ok(self):
        src = self.ingress(
            "  tls:\n"
            "    - hosts: [www.example.com]\n"
            "      secretName: web-tls\n"
            "  rules:\n"
            "    - host: www.example.com\n")
        self.assertNotIn("KT027", codes(src))

    def test_nginx_snippet_annotation(self):
        src = self.ingress(
            "  rules: []\n",
            annotations="  annotations:\n"
            "    nginx.ingress.kubernetes.io/"
            "server-snippet: \"location /x { return 200; }\"\n")
        # annotations belong under metadata; rebuild properly
        src = ("apiVersion: networking.k8s.io/v1\n"
               "kind: Ingress\n"
               "metadata:\n"
               "  name: web\n"
               "  namespace: prod\n"
               "  annotations:\n"
               "    nginx.ingress.kubernetes.io/"
               "server-snippet: \"location /x { return 200; }\"\n"
               "spec:\n  rules: []\n")
        self.assertIn("KT028", codes(src))

    def test_nginx_plain_annotation_ok(self):
        src = ("apiVersion: networking.k8s.io/v1\n"
               "kind: Ingress\n"
               "metadata:\n"
               "  name: web\n"
               "  namespace: prod\n"
               "  annotations:\n"
               "    nginx.ingress.kubernetes.io/"
               "rewrite-target: /\n"
               "spec:\n  rules: []\n")
        self.assertNotIn("KT028", codes(src))

    def test_ingress_backend_unknown_service(self):
        src = self.ingress(
            "  tls: [{hosts: [www.example.com], "
            "secretName: web-tls}]\n"
            "  rules:\n"
            "    - host: www.example.com\n"
            "      http:\n"
            "        paths:\n"
            "          - path: /\n"
            "            pathType: Prefix\n"
            "            backend:\n"
            "              service:\n"
            "                name: ghost\n"
            "                port: {number: 80}\n")
        self.assertIn("KT044", codes(src))

    def test_ingress_backend_known_service_ok(self):
        self.assertNotIn("KT044", codes(CLEAN))


class RbacAndPolicies(unittest.TestCase):
    def test_rbac_wildcard_verbs(self):
        src = doc("rbac.authorization.k8s.io/v1", "Role",
                  "rules:\n"
                  "  - apiGroups: [\"\"]\n"
                  "    resources: [pods]\n"
                  "    verbs: [\"*\"]\n")
        self.assertIn("KT025", codes(src))

    def test_rbac_wildcard_resources(self):
        src = doc("rbac.authorization.k8s.io/v1",
                  "ClusterRole",
                  "rules:\n"
                  "  - apiGroups: [apps]\n"
                  "    resources: [\"*\"]\n"
                  "    verbs: [get, list]\n",
                  namespace=None)
        self.assertIn("KT025", codes(src))

    def test_rbac_wildcard_api_groups(self):
        src = doc("rbac.authorization.k8s.io/v1", "Role",
                  "rules:\n"
                  "  - apiGroups: [\"*\"]\n"
                  "    resources: [pods]\n"
                  "    verbs: [get]\n")
        self.assertIn("KT025", codes(src))

    def test_rbac_scoped_ok(self):
        src = doc("rbac.authorization.k8s.io/v1", "Role",
                  "rules:\n"
                  "  - apiGroups: [\"\"]\n"
                  "    resources: [pods]\n"
                  "    verbs: [get, list, watch]\n")
        self.assertNotIn("KT025", codes(src))

    def test_cluster_admin_binding(self):
        src = doc("rbac.authorization.k8s.io/v1",
                  "ClusterRoleBinding",
                  "roleRef:\n"
                  "  apiGroup: rbac.authorization.k8s.io\n"
                  "  kind: ClusterRole\n"
                  "  name: cluster-admin\n",
                  namespace=None)
        self.assertIn("KT026", codes(src))

    def test_scoped_role_binding_ok(self):
        src = doc("rbac.authorization.k8s.io/v1",
                  "RoleBinding",
                  "roleRef:\n"
                  "  apiGroup: rbac.authorization.k8s.io\n"
                  "  kind: Role\n"
                  "  name: web-reader\n")
        self.assertNotIn("KT026", codes(src))

    def test_networkpolicy_allow_all_cidr(self):
        src = doc("networking.k8s.io/v1", "NetworkPolicy",
                  "spec:\n"
                  "  podSelector: {matchLabels: {app: web}}\n"
                  "  ingress:\n"
                  "    - from:\n"
                  "        - ipBlock: {cidr: 0.0.0.0/0}\n")
        self.assertIn("KT037", codes(src))

    def test_networkpolicy_empty_ingress_rule(self):
        src = doc("networking.k8s.io/v1", "NetworkPolicy",
                  "spec:\n"
                  "  podSelector: {matchLabels: {app: web}}\n"
                  "  ingress:\n"
                  "    - {}\n")
        # flow empty mapping as a list item
        self.assertIn("KT037", codes(src))

    def test_networkpolicy_ports_only_egress(self):
        src = doc("networking.k8s.io/v1", "NetworkPolicy",
                  "spec:\n"
                  "  podSelector: {matchLabels: {app: web}}\n"
                  "  egress:\n"
                  "    - ports: [{port: 443}]\n")
        self.assertIn("KT037", codes(src))

    def test_networkpolicy_scoped_ok(self):
        src = doc("networking.k8s.io/v1", "NetworkPolicy",
                  "spec:\n"
                  "  podSelector: {matchLabels: {app: web}}\n"
                  "  ingress:\n"
                  "    - from:\n"
                  "        - podSelector:\n"
                  "            matchLabels: {app: api}\n"
                  "      ports: [{port: 8080}]\n")
        self.assertNotIn("KT037", codes(src))

    def test_networkpolicy_deny_all_ok(self):
        src = doc("networking.k8s.io/v1", "NetworkPolicy",
                  "spec:\n"
                  "  podSelector: {}\n"
                  "  policyTypes: [Ingress, Egress]\n")
        self.assertNotIn("KT037", codes(src))

    def test_pdb_min_available_100(self):
        src = doc("policy/v1", "PodDisruptionBudget",
                  "spec:\n  minAvailable: 100%\n")
        self.assertIn("KT054", codes(src))

    def test_pdb_max_unavailable_zero(self):
        src = doc("policy/v1", "PodDisruptionBudget",
                  "spec:\n  maxUnavailable: 0\n")
        self.assertIn("KT054", codes(src))

    def test_pdb_ok(self):
        src = doc("policy/v1", "PodDisruptionBudget",
                  "spec:\n  maxUnavailable: 1\n")
        self.assertNotIn("KT054", codes(src))


class CronHpaAndMetadata(unittest.TestCase):
    def cronjob(self, spec):
        return doc("batch/v1", "CronJob", "spec:\n" + spec)

    def test_cronjob_concurrency_allow(self):
        src = self.cronjob(
            "  schedule: \"0 2 * * *\"\n"
            "  concurrencyPolicy: Allow\n")
        self.assertIn("KT034", codes(src))

    def test_cronjob_concurrency_forbid_ok(self):
        src = self.cronjob(
            "  schedule: \"0 2 * * *\"\n"
            "  concurrencyPolicy: Forbid\n")
        self.assertNotIn("KT034", codes(src))

    def test_invalid_cron_minute(self):
        src = self.cronjob("  schedule: \"61 2 * * *\"\n")
        self.assertIn("KT035", codes(src))

    def test_invalid_cron_field_count(self):
        src = self.cronjob("  schedule: \"0 2 * *\"\n")
        self.assertIn("KT035", codes(src))

    def test_invalid_cron_step(self):
        src = self.cronjob("  schedule: \"*/0 2 * * *\"\n")
        self.assertIn("KT035", codes(src))

    def test_invalid_cron_month_name(self):
        src = self.cronjob("  schedule: \"0 2 * FOO *\"\n")
        self.assertIn("KT035", codes(src))

    def test_valid_cron_ok(self):
        src = self.cronjob(
            "  schedule: \"*/15 9-17 * * MON-FRI\"\n")
        self.assertNotIn("KT035", codes(src))

    def test_cron_descriptor_ok(self):
        src = self.cronjob("  schedule: \"@daily\"\n")
        self.assertNotIn("KT035", codes(src))

    def hpa(self, minimum, maximum):
        return doc("autoscaling/v2",
                   "HorizontalPodAutoscaler",
                   "spec:\n"
                   "  minReplicas: %d\n"
                   "  maxReplicas: %d\n"
                   % (minimum, maximum))

    def test_hpa_min_equals_max(self):
        self.assertIn("KT036", codes(self.hpa(3, 3)))

    def test_hpa_min_above_max(self):
        findings = [f for f in scan_text(self.hpa(5, 3))
                    if f.code == "KT036"]
        self.assertEqual("error", findings[0].severity)

    def test_hpa_range_ok(self):
        self.assertNotIn("KT036", codes(self.hpa(2, 10)))

    def test_default_namespace(self):
        src = doc("v1", "ConfigMap", "data: {a: b}\n",
                  namespace="default")
        self.assertIn("KT021", codes(src))

    def test_named_namespace_ok(self):
        src = doc("v1", "ConfigMap", "data: {a: b}\n")
        found = codes(src)
        self.assertNotIn("KT021", found)
        self.assertNotIn("KT022", found)

    def test_missing_namespace(self):
        src = doc("v1", "ConfigMap", "data: {a: b}\n",
                  namespace=None)
        self.assertIn("KT022", codes(src))

    def test_cluster_scoped_no_namespace_ok(self):
        src = doc("rbac.authorization.k8s.io/v1",
                  "ClusterRole", "rules: []\n",
                  namespace=None)
        self.assertNotIn("KT022", codes(src))

    def test_invalid_name_underscore(self):
        src = doc("v1", "Service", "spec: {}\n",
                  name="web_svc")
        self.assertIn("KT041", codes(src))

    def test_invalid_name_uppercase(self):
        src = doc("apps/v1", "Deployment", "spec: {}\n",
                  name="WebApp")
        self.assertIn("KT041", codes(src))

    def test_valid_name_ok(self):
        src = doc("v1", "Service", "spec: {}\n",
                  name="web-svc-2")
        self.assertNotIn("KT041", codes(src))

    def test_invalid_namespace_name(self):
        src = doc("v1", "ConfigMap", "data: {a: b}\n",
                  namespace="Prod_NS")
        self.assertIn("KT041", codes(src))

    def test_duplicate_yaml_key(self):
        src = ("apiVersion: apps/v1\nkind: Deployment\n"
               "metadata: {name: web, namespace: prod}\n"
               "spec:\n  replicas: 2\n  replicas: 3\n")
        self.assertIn("KT040", codes(src))

    def test_duplicate_key_in_labels(self):
        src = pod(labels="app: web").replace(
            "labels: {app: web}",
            "labels:\n    app: web\n    app: api")
        self.assertIn("KT040", codes(src))

    def test_no_duplicate_keys_ok(self):
        self.assertNotIn("KT040", codes(CLEAN))


class DeprecatedApis(unittest.TestCase):
    def check(self, api, kind):
        return codes(doc(api, kind, "spec: {}\n",
                         namespace=None))

    def test_extensions_ingress(self):
        self.assertIn("KT039", self.check(
            "extensions/v1beta1", "Ingress"))

    def test_batch_v1beta1_cronjob(self):
        self.assertIn("KT039", self.check(
            "batch/v1beta1", "CronJob"))

    def test_policy_v1beta1_pdb(self):
        self.assertIn("KT039", self.check(
            "policy/v1beta1", "PodDisruptionBudget"))

    def test_autoscaling_v2beta1(self):
        self.assertIn("KT039", self.check(
            "autoscaling/v2beta1", "HorizontalPodAutoscaler"))

    def test_autoscaling_v2beta2(self):
        self.assertIn("KT039", self.check(
            "autoscaling/v2beta2", "HorizontalPodAutoscaler"))

    def test_rbac_v1alpha1(self):
        self.assertIn("KT039", self.check(
            "rbac.authorization.k8s.io/v1alpha1", "Role"))

    def test_apps_v1beta1(self):
        self.assertIn("KT039", self.check(
            "apps/v1beta1", "Deployment"))

    def test_networking_v1beta1_ingress(self):
        self.assertIn("KT039", self.check(
            "networking.k8s.io/v1beta1", "Ingress"))

    def test_current_apis_ok(self):
        for api, kind in (("apps/v1", "Deployment"),
                          ("batch/v1", "CronJob"),
                          ("policy/v1", "PodDisruptionBudget"),
                          ("autoscaling/v2",
                           "HorizontalPodAutoscaler"),
                          ("networking.k8s.io/v1", "Ingress"),
                          ("v1", "Service")):
            self.assertNotIn("KT039", self.check(api, kind),
                             api)


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "clean.yml", CLEAN)
            rc, out, _err = run_cli([path])
        self.assertEqual(0, rc)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_trap_file_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "trap.yml", pod(
                container(image="nginx:latest")))
            rc, out, _err = run_cli([path])
        self.assertEqual(1, rc)
        self.assertIn("KT012", out)
        self.assertIn("image-latest-or-untagged", out)

    def test_info_only_exit_zero(self):
        # Filter to error to isolate the exit-code rule:
        # findings below the threshold do not fail the run.
        rc, out, _err = run_cli(
            ["--min-severity", "error", "-"],
            stdin_text=pod())
        self.assertEqual(0, rc)

    def test_missing_file_exit_two(self):
        rc, _out, err = run_cli(["/nonexistent/nope.yml"])
        self.assertEqual(2, rc)
        self.assertIn("no such file", err)

    def test_no_paths_exit_two(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(2, ctx.exception.code)

    def test_stdin(self):
        rc, out, _err = run_cli(
            ["-"], stdin_text=pod(container(
                image="nginx:latest")))
        self.assertEqual(1, rc)
        self.assertIn("<stdin>", out)
        self.assertIn("KT012", out)

    def test_json_output(self):
        rc, out, _err = run_cli(
            ["--json", "-"],
            stdin_text=pod(container(image="nginx:latest")))
        payload = json.loads(out)
        self.assertEqual(1, payload["files"])
        self.assertGreaterEqual(payload["summary"]["warning"], 1)
        finding = [f for f in payload["findings"]
                   if f["code"] == "KT012"][0]
        self.assertEqual("warning", finding["severity"])
        self.assertEqual("image-latest-or-untagged",
                         finding["rule"])
        self.assertGreater(finding["line"], 0)

    def test_format_json(self):
        rc, out, _err = run_cli(
            ["--format", "json", "-"], stdin_text=CLEAN)
        payload = json.loads(out)
        self.assertEqual([], payload["findings"])
        self.assertEqual(0, rc)

    def test_format_text(self):
        rc, out, _err = run_cli(
            ["--format", "text", "-"], stdin_text=CLEAN)
        self.assertIn("kubernetes-traps: 1 file(s)", out)
        self.assertEqual(0, rc)

    def test_min_severity_filters_and_exit(self):
        src = pod(container(image="nginx:latest"))
        rc, out, _err = run_cli(
            ["--min-severity", "error", "-"], stdin_text=src)
        self.assertNotIn("KT012", out)
        self.assertEqual(0, rc)

    def test_min_severity_warning_keeps_warnings(self):
        src = pod(container(image="nginx:latest"))
        rc, out, _err = run_cli(
            ["--min-severity", "warning", "-"],
            stdin_text=src)
        self.assertIn("KT012", out)
        self.assertEqual(1, rc)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "a.yml", CLEAN)
            sub = os.path.join(tmp, "sub")
            os.mkdir(sub)
            self.write(sub, "b.yaml",
                       pod(container(image="nginx:latest")))
            self.write(tmp, "notes.txt", "image: nginx:latest\n")
            rc, out, _err = run_cli([tmp])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)
        self.assertIn("KT012", out)

    def test_directory_scan_skips_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            git = os.path.join(tmp, ".git")
            os.mkdir(git)
            self.write(git, "trap.yml",
                       pod(container(image="nginx:latest")))
            self.write(tmp, "clean.yml", CLEAN)
            rc, out, _err = run_cli([tmp])
        self.assertEqual(0, rc)
        self.assertIn("1 file(s)", out)

    def test_empty_directory_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _out, err = run_cli([tmp])
        self.assertEqual(2, rc)
        self.assertIn("no *.yml/*.yaml", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.write(tmp, "a.yml", CLEAN)
            b = self.write(tmp, "b.yml",
                           pod(container(image="nginx")))
            rc, out, _err = run_cli([a, b])
        self.assertEqual(1, rc)
        self.assertIn("2 file(s)", out)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(0, ctx.exception.code)

    def test_help(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(0, ctx.exception.code)
        self.assertIn("--min-severity", out.getvalue())


class RuleTable(unittest.TestCase):
    def test_at_least_forty_rules(self):
        self.assertGreaterEqual(len(RULES), 40)

    def test_every_rule_has_severity(self):
        self.assertEqual(set(RULES), set(SEVERITIES))

    def test_severities_are_valid(self):
        for severity in SEVERITIES.values():
            self.assertIn(severity,
                          ("error", "warning", "info"))

    def test_codes_are_stable_shape(self):
        for code in RULES:
            self.assertRegex(code, r"^KT\d{3}$")

    def test_example_file_spread(self):
        path = os.path.join(os.path.dirname(__file__), "..",
                            "examples", "web-app.yml")
        findings = scan_file(path)
        counts = {"error": 0, "warning": 0, "info": 0}
        for finding in findings:
            counts[finding.severity] += 1
            # No unformatted %-placeholders in messages.
            self.assertNotIn("%s", finding.message)
            self.assertNotIn("%r", finding.message)
            self.assertNotIn("%d", finding.message)
        self.assertGreater(counts["error"], 5)
        self.assertGreater(counts["warning"], 10)
        self.assertGreater(counts["info"], 3)
        triggered = {f.code for f in findings}
        self.assertGreaterEqual(len(triggered), 45)


if __name__ == "__main__":
    unittest.main()
