"""Scan Kubernetes manifests for traps that nothing complains about.

A manifest is YAML that also happens to be a security
boundary, a scheduling contract, and a small distributed
system, and the failures live in the seams. Somebody copied a
debug snippet with ``privileged: true`` into the production
Deployment, and the container quietly got every capability
and device access on the node, which is most of the way to
root on the host. Somebody else set ``runAsUser: 0`` to make
a volume permission error go away, and it stayed. An image
with no tag means ``:latest``, so a pod that restarts on
Tuesday runs different code from its sibling that restarted
on Monday, and a rollback rolls back to whatever ``latest``
points at now. A ``hostPath`` volume mounted for a log
directory also mounts whatever else lives on that node path.
A ConfigMap mounted with ``subPath`` never receives updates,
so the config change that "deployed fine" changed nothing.
``memory: "512M"`` is 512 million bytes, not 512 mebibytes,
and ``cpu: "500"`` is five hundred whole cores, not five
hundred millicores, so the pod sits Pending forever waiting
for a node that does not exist. None of these make the YAML
invalid, the API server accepts almost all of them, and
several only matter on the day a container is compromised or
a node drains.

kubernetes-traps reads manifests line by line, tracking
indentation to recover documents, pod templates, containers,
volumes, services and the rest, and flags the shapes that
produce those bugs, explaining in plain English what
Kubernetes actually does with the manifest and what to write
instead: drop the privilege and add back the one capability
you need, pin the image to a tag or digest, set requests
and limits, mount the ConfigMap without ``subPath``, write
``512Mi`` and ``500m``. Point it at files, a directory, or
stdin. Standard-library Python 3.9+, no dependencies, and
in particular no YAML library: the parser is
indentation-based and deliberately narrow, which the README
documents as a limitation.

It complements kube-linter, Polaris and kubeconform; it
does not replace them. kubeconform validates manifests
against the real Kubernetes schemas, and kube-linter and
Polaris do deeper policy checking with proper YAML parsing.
If you can run those, run them. What this gives you is a
zero-install pass that runs anywhere Python runs, with no
downloads and no configuration, that puts the security traps
and the correctness traps in one list: the privileged
container and the wildcard RBAC rule next to the duplicate
YAML key, the selector that matches no template labels, the
invalid cron schedule, the memory request larger than its
limit. Detection is shape-based, so a manifest formatted
very unusually (flow mappings everywhere, anchors carrying
whole pod specs, Helm templating) can be misread; the
common two-space layout, including kubectl's indentless
sequences, is read accurately.
"""

import argparse
import json
import os
import re
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the
# code never changes once shipped, so CI baselines can key
# on it.
RULES = {
    "KT001": "invalid-manifest-structure",
    "KT002": "privileged-container",
    "KT003": "run-as-root",
    "KT004": "run-as-non-root-false",
    "KT005": "missing-run-as-non-root",
    "KT006": "allow-privilege-escalation",
    "KT007": "missing-read-only-root-filesystem",
    "KT008": "dangerous-capability",
    "KT009": "host-network",
    "KT010": "host-pid-or-ipc",
    "KT011": "hostpath-volume",
    "KT012": "image-latest-or-untagged",
    "KT013": "missing-resource-requests",
    "KT014": "missing-resource-limits",
    "KT015": "request-exceeds-limit",
    "KT016": "identical-liveness-readiness-probes",
    "KT017": "zero-termination-grace-period",
    "KT018": "single-replica",
    "KT019": "deployment-downtime-strategy",
    "KT020": "nodeport-service",
    "KT021": "default-namespace",
    "KT022": "missing-namespace",
    "KT023": "plaintext-secret",
    "KT024": "automount-service-account-token",
    "KT025": "rbac-wildcard",
    "KT026": "cluster-admin-binding",
    "KT027": "ingress-without-tls",
    "KT028": "nginx-snippet-annotation",
    "KT029": "emptydir-for-data",
    "KT030": "subpath-config-mount",
    "KT031": "seccomp-unconfined",
    "KT032": "missing-seccomp-profile",
    "KT033": "share-process-namespace",
    "KT034": "cronjob-concurrency-allow",
    "KT035": "invalid-cron-schedule",
    "KT036": "hpa-fixed-replica-count",
    "KT037": "networkpolicy-allows-all",
    "KT038": "privileged-container-port",
    "KT039": "deprecated-api-version",
    "KT040": "duplicate-yaml-key",
    "KT041": "invalid-resource-name",
    "KT042": "selector-template-mismatch",
    "KT043": "service-selector-matches-nothing",
    "KT044": "ingress-backend-unknown-service",
    "KT045": "missing-app-label",
    "KT046": "memory-quantity-unit-trap",
    "KT047": "cpu-quantity-unit-trap",
    "KT048": "missing-health-probes",
    "KT049": "host-port",
    "KT050": "invalid-restart-policy",
    "KT051": "volume-mount-without-volume",
    "KT052": "duplicate-env-var",
    "KT053": "service-target-port-mismatch",
    "KT054": "pdb-blocks-voluntary-disruption",
}

SEVERITIES = {
    "KT001": "error", "KT002": "error", "KT003": "error",
    "KT004": "error", "KT005": "info", "KT006": "warning",
    "KT007": "info", "KT008": "error", "KT009": "error",
    "KT010": "error", "KT011": "warning", "KT012": "warning",
    "KT013": "warning", "KT014": "warning", "KT015": "error",
    "KT016": "warning", "KT017": "warning", "KT018": "info",
    "KT019": "warning", "KT020": "warning", "KT021": "warning",
    "KT022": "info", "KT023": "warning", "KT024": "warning",
    "KT025": "error", "KT026": "error", "KT027": "warning",
    "KT028": "error", "KT029": "warning", "KT030": "warning",
    "KT031": "warning", "KT032": "info", "KT033": "warning",
    "KT034": "info", "KT035": "error", "KT036": "warning",
    "KT037": "warning", "KT038": "info", "KT039": "warning",
    "KT040": "warning", "KT041": "error", "KT042": "error",
    "KT043": "warning", "KT044": "info", "KT045": "info",
    "KT046": "info", "KT047": "warning", "KT048": "warning",
    "KT049": "warning", "KT050": "error", "KT051": "error",
    "KT052": "warning", "KT053": "warning", "KT054": "warning",
}

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".eggs", "dist", "build"}

# Kinds that live outside any namespace; a missing
# namespace: on these is correct, not a trap.
CLUSTER_SCOPED = {
    "Namespace", "Node", "PersistentVolume", "ClusterRole",
    "ClusterRoleBinding", "CustomResourceDefinition",
    "StorageClass", "APIService", "MutatingWebhookConfiguration",
    "ValidatingWebhookConfiguration", "PriorityClass",
    "RuntimeClass", "CSIDriver", "CSINode", "PodSecurityPolicy",
    "IngressClass", "VolumeAttachment", "TokenReview",
    "SelfSubjectAccessReview", "SelfSubjectRulesReview",
    "SubjectAccessReview", "CertificateSigningRequest",
    "FlowSchema", "PriorityLevelConfiguration",
}
# Kinds known to be namespaced, where a missing namespace
# means "wherever kubectl happens to point". Unknown kinds
# (custom resources) are left alone: they may be
# cluster-scoped and this tool cannot know.
NAMESPACED_KINDS = {
    "Pod", "Deployment", "StatefulSet", "DaemonSet",
    "ReplicaSet", "Job", "CronJob", "Service", "Ingress",
    "ConfigMap", "Secret", "ServiceAccount", "Role",
    "RoleBinding", "PersistentVolumeClaim", "NetworkPolicy",
    "PodDisruptionBudget", "HorizontalPodAutoscaler",
    "LimitRange", "ResourceQuota", "Endpoints",
    "EndpointSlice", "Lease", "PodTemplate", "Event",
}
# Workloads whose spec.template is a pod template.
TEMPLATE_KINDS = {"Deployment", "StatefulSet", "DaemonSet",
                  "ReplicaSet", "Job"}
# Capabilities that are most of the way to host root.
ERROR_CAPABILITIES = {"ALL", "SYS_ADMIN", "NET_ADMIN"}
WARNING_CAPABILITIES = {
    "SYS_PTRACE", "DAC_OVERRIDE", "DAC_READ_SEARCH",
    "NET_RAW", "SYS_MODULE", "SYS_TIME", "SYSLOG",
    "AUDIT_CONTROL", "MAC_ADMIN", "SETUID", "SETGID",
    "CHOWN", "FOWNER", "MKNOD", "NET_BIND_SERVICE",
}
# hostPath prefixes that hand over the node itself.
SENSITIVE_HOSTPATHS = (
    "/", "/etc", "/root", "/proc", "/sys", "/var/run",
    "/run", "/var/lib/kubelet", "/var/lib/docker",
    "/home", "/boot", "/dev",
)
# (apiVersion, kind or None) -> (replacement, note). Only
# versions removed from, or long deprecated in, current
# clusters; the note gives the removal release where it is
# well established.
DEPRECATED_APIS = {
    ("extensions/v1beta1", "Ingress"):
        ("networking.k8s.io/v1", "removed in Kubernetes 1.22"),
    ("extensions/v1beta1", None):
        ("apps/v1", "removed in Kubernetes 1.16-1.22 "
                    "depending on the kind"),
    ("apps/v1beta1", None):
        ("apps/v1", "removed in Kubernetes 1.16"),
    ("apps/v1beta2", None):
        ("apps/v1", "removed in Kubernetes 1.16"),
    ("batch/v1beta1", "CronJob"):
        ("batch/v1", "removed in Kubernetes 1.25"),
    ("batch/v2alpha1", "CronJob"):
        ("batch/v1", "removed in Kubernetes 1.25"),
    ("policy/v1beta1", "PodDisruptionBudget"):
        ("policy/v1", "removed in Kubernetes 1.25"),
    ("policy/v1beta1", "PodSecurityPolicy"):
        ("Pod Security Standards",
         "removed in Kubernetes 1.25"),
    ("autoscaling/v2beta1", None):
        ("autoscaling/v2", "removed in Kubernetes 1.25"),
    ("autoscaling/v2beta2", None):
        ("autoscaling/v2", "removed in Kubernetes 1.26"),
    ("networking.k8s.io/v1beta1", "Ingress"):
        ("networking.k8s.io/v1", "removed in Kubernetes 1.22"),
    ("networking.k8s.io/v1beta1", "IngressClass"):
        ("networking.k8s.io/v1", "removed in Kubernetes 1.22"),
    ("rbac.authorization.k8s.io/v1alpha1", None):
        ("rbac.authorization.k8s.io/v1",
         "removed from current clusters"),
    ("rbac.authorization.k8s.io/v1beta1", None):
        ("rbac.authorization.k8s.io/v1",
         "removed from current clusters"),
    ("admissionregistration.k8s.io/v1beta1", None):
        ("admissionregistration.k8s.io/v1",
         "removed in Kubernetes 1.22"),
    ("apiextensions.k8s.io/v1beta1", None):
        ("apiextensions.k8s.io/v1",
         "removed in Kubernetes 1.22"),
    ("certificates.k8s.io/v1beta1", None):
        ("certificates.k8s.io/v1",
         "removed in Kubernetes 1.22"),
    ("discovery.k8s.io/v1beta1", None):
        ("discovery.k8s.io/v1", "removed in Kubernetes 1.25"),
    ("events.k8s.io/v1beta1", None):
        ("events.k8s.io/v1", "removed in Kubernetes 1.25"),
    ("flowcontrol.apiserver.k8s.io/v1beta1", None):
        ("flowcontrol.apiserver.k8s.io/v1",
         "removed in Kubernetes 1.26"),
    ("flowcontrol.apiserver.k8s.io/v1beta2", None):
        ("flowcontrol.apiserver.k8s.io/v1",
         "removed from current clusters"),
    ("node.k8s.io/v1alpha1", None):
        ("node.k8s.io/v1", "removed from current clusters"),
    ("node.k8s.io/v1beta1", None):
        ("node.k8s.io/v1", "removed in Kubernetes 1.25"),
    ("scheduling.k8s.io/v1alpha1", None):
        ("scheduling.k8s.io/v1",
         "removed from current clusters"),
    ("scheduling.k8s.io/v1beta1", None):
        ("scheduling.k8s.io/v1",
         "removed from current clusters"),
    ("storage.k8s.io/v1alpha1", None):
        ("storage.k8s.io/v1", "removed from current clusters"),
    ("storage.k8s.io/v1beta1", None):
        ("storage.k8s.io/v1", "removed from current clusters"),
    ("coordination.k8s.io/v1beta1", None):
        ("coordination.k8s.io/v1",
         "removed from current clusters"),
    ("authentication.k8s.io/v1beta1", None):
        ("authentication.k8s.io/v1",
         "removed from current clusters"),
    ("authorization.k8s.io/v1beta1", None):
        ("authorization.k8s.io/v1",
         "removed from current clusters"),
}
SECRET_NAME_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|credential|"
    r"client[_-]?secret|auth[_-]?key)", re.I)
KEY_RE = re.compile(
    r"^(?P<key>\"[^\"]+\"|'[^']+'|[^:\s][^:]*?)\s*:"
    r"(?:\s+(?P<val>.*))?$")
BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*(#.*)?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
DNS_SUBDOMAIN_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
QUANTITY_RE = re.compile(
    r"^(?P<num>[0-9]+(?:\.[0-9]*)?|\.[0-9]+)"
    r"(?P<suffix>[a-zA-Z]{0,3})$")


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "KT002"
    rule: str       # slug, e.g. "privileged-container"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


class Node(object):
    """One parsed YAML value and where it was written.

    ``value`` is a dict of str -> Node, a list of Node, a
    scalar string, or None for an empty/null value. Scalars
    stay strings; the checks that care convert explicitly,
    which is also how the unit traps get caught.
    """

    __slots__ = ("value", "line", "col")

    def __init__(self, value, line, col=0):
        self.value = value
        self.line = line
        self.col = col

    def get(self, key, default=None):
        if isinstance(self.value, dict):
            return self.value.get(key, default)
        return default

    def child(self, *keys):
        node = self
        for key in keys:
            if node is None:
                return None
            node = node.get(key)
        return node

    def scalar(self, default=None):
        if isinstance(self.value, str):
            return self.value
        return default

    def items(self):
        if isinstance(self.value, list):
            return self.value
        return []

    def mapping(self):
        if isinstance(self.value, dict):
            return self.value
        return {}

    def __repr__(self):
        return "Node(%r, line=%d)" % (self.value, self.line)


def _unquote(value):
    value = (value or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and \
            value[0] in "\"'":
        inner = value[1:-1]
        if value[0] == "'":
            return inner.replace("''", "'")
        return inner
    return value


def _strip_comment(value):
    """Inline value with a trailing YAML comment removed."""
    value = (value or "").strip()
    if value[:1] in "\"'":
        return value
    pos = value.find(" #")
    if pos != -1:
        value = value[:pos].rstrip()
    return value


def _is_true(node):
    return node is not None and \
        (node.scalar("") or "").strip().lower() in (
            "true", "yes", "on")


def _is_false(node):
    return node is not None and \
        (node.scalar("") or "").strip().lower() in (
            "false", "no", "off")


def _as_int(node):
    if node is None:
        return None
    text = (node.scalar("") or "").strip()
    try:
        return int(text)
    except ValueError:
        return None


def _templated(text):
    return text is not None and ("{{" in text or
                                 "${" in text)


# ----------------------------------------------------------
# Indentation-based YAML subset parser
# ----------------------------------------------------------
class _Line(NamedTuple):
    indent: int
    text: str       # stripped content
    line: int       # 1-based


class _Parser(object):
    """Recover documents from block-style YAML.

    Handles block mappings and sequences (including
    kubectl's indentless sequences, where ``- item`` sits at
    the same indentation as its parent key), flow mappings
    and sequences on one line, quoted scalars, block scalars
    (content skipped: a ConfigMap script is data, not
    manifest structure), anchors (stripped) and aliases
    (kept as opaque scalars). Duplicate keys in one mapping
    are recorded for KT040. Anything it cannot read becomes
    an opaque scalar rather than an exception.
    """

    def __init__(self, raw_lines):
        self.raw_lines = raw_lines
        self.duplicates = []   # (key, line, first_line)
        self.documents = []    # list of Node or None
        self._split_documents()

    def _split_documents(self):
        chunks = [[]]
        for i, raw in enumerate(self.raw_lines):
            stripped = raw.strip()
            if stripped == "---" or \
                    stripped.startswith("--- "):
                chunks.append([])
                rest = stripped[3:].strip()
                if rest:
                    chunks[-1].append(_Line(0, rest, i + 1))
                continue
            if stripped == "...":
                chunks.append([])
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            chunks[-1].append(_Line(indent, stripped, i + 1))
        for chunk in chunks:
            lines = [ln for ln in chunk
                     if ln.text and not ln.text.startswith("#")]
            if not lines:
                continue
            self.lines = lines
            self.pos = 0
            self.documents.append(self._parse_block(
                lines[0].indent))

    def _peek(self):
        if self.pos < len(self.lines):
            return self.lines[self.pos]
        return None

    def _parse_block(self, indent):
        line = self._peek()
        if line is None:
            return Node(None, 1)
        if line.text == "-" or line.text.startswith("- "):
            return self._parse_list(line.indent)
        if KEY_RE.match(line.text):
            return self._parse_map(line.indent)
        # A bare scalar (or a multi-line plain scalar):
        # consume lines at this depth or deeper.
        start = line
        parts = []
        while True:
            line = self._peek()
            if line is None or line.indent < indent:
                break
            parts.append(line.text)
            self.pos += 1
        return Node(" ".join(parts), start.line, start.indent)

    def _parse_map(self, indent, first=None):
        entries = {}
        first_lines = {}
        start_line = first.line if first else (
            self._peek().line if self._peek() else 1)
        pending = first
        while True:
            if pending is not None:
                line, pending = pending, None
            else:
                line = self._peek()
                if line is None or line.indent != indent or \
                        line.text == "-" or \
                        line.text.startswith("- "):
                    break
                self.pos += 1
            match = KEY_RE.match(line.text)
            if not match:
                continue
            key = _unquote(match.group("key").strip())
            raw_value = match.group("val")
            value = self._value_after_key(
                raw_value, line, indent)
            if key in entries and key != "<<":
                self.duplicates.append(
                    (key, line.line, first_lines[key]))
                # Keep the first value for the checks; real
                # parsers usually keep the last, which is
                # exactly the trap KT040 reports.
                continue
            entries[key] = value
            first_lines[key] = line.line
        return Node(entries, start_line, indent)

    def _value_after_key(self, raw_value, line, indent):
        value = _strip_comment(raw_value or "")
        # Strip an anchor or tag: "key: &anchor" with the
        # real value in the block below, or "&a value".
        anchored = re.match(
            r"^(?:&[\w\-]+|!!?\w+)(?:\s+(.*))?$", value)
        if anchored:
            value = (anchored.group(1) or "").strip()
        if BLOCK_SCALAR_RE.match(value):
            self._skip_block_scalar(indent)
            return Node("", line.line, indent)
        if value:
            return self._inline_value(value, line, indent)
        nxt = self._peek()
        if nxt is None:
            return Node(None, line.line, indent)
        if nxt.indent > indent:
            return self._parse_block(nxt.indent)
        if nxt.indent == indent and (nxt.text == "-" or
                                     nxt.text.startswith("- ")):
            # Indentless sequence: kubectl's style.
            return self._parse_list(indent)
        return Node(None, line.line, indent)

    def _skip_block_scalar(self, indent):
        while True:
            line = self._peek()
            if line is None or line.indent <= indent:
                return
            self.pos += 1

    def _parse_list(self, indent):
        items = []
        start = self._peek()
        start_line = start.line if start else 1
        while True:
            line = self._peek()
            if line is None or line.indent != indent or \
                    not (line.text == "-" or
                         line.text.startswith("- ")):
                break
            self.pos += 1
            content = line.text[1:].strip()
            if not content:
                nxt = self._peek()
                if nxt is not None and nxt.indent > indent:
                    items.append(self._parse_block(nxt.indent))
                else:
                    items.append(Node(None, line.line, indent))
            elif KEY_RE.match(content):
                # "- name: web" opens a mapping whose other
                # keys align under "name", two columns in.
                virtual = _Line(indent + 2, content, line.line)
                items.append(self._parse_map(
                    indent + 2, first=virtual))
            elif content.startswith("- "):
                virtual = _Line(indent + 2, content, line.line)
                self.lines.insert(self.pos, virtual)
                items.append(self._parse_list(indent + 2))
            else:
                items.append(self._inline_value(
                    _strip_comment(content), line, indent))
                # Swallow wrapped plain-scalar continuations.
                while True:
                    nxt = self._peek()
                    if nxt is None or nxt.indent <= indent or \
                            KEY_RE.match(nxt.text):
                        break
                    self.pos += 1
        return Node(items, start_line, indent)

    def _inline_value(self, value, line, indent):
        if value[:1] in "[{":
            node, _ = _parse_flow(value, line.line, indent)
            return node
        return Node(_unquote(value), line.line, indent)


def _parse_flow(text, line, col):
    """Parse a one-line flow value: {a: b}, [1, 2], 'x'."""
    text = text.strip()
    if not text:
        return Node(None, line, col), ""
    if text[0] == "{":
        entries = {}
        rest = text[1:].lstrip()
        while rest and not rest.startswith("}"):
            match = re.match(
                r"(\"[^\"]+\"|'[^']+'|[^:,{}\[\]]+?)\s*:\s*",
                rest)
            if not match:
                break
            key = _unquote(match.group(1).strip())
            value, rest = _parse_flow(
                rest[match.end():], line, col)
            entries.setdefault(key, value)
            rest = rest.lstrip()
            if rest.startswith(","):
                rest = rest[1:].lstrip()
        if rest.startswith("}"):
            rest = rest[1:]
        return Node(entries, line, col), rest
    if text[0] == "[":
        items = []
        rest = text[1:].lstrip()
        while rest and not rest.startswith("]"):
            value, rest = _parse_flow(rest, line, col)
            items.append(value)
            rest = rest.lstrip()
            if rest.startswith(","):
                rest = rest[1:].lstrip()
        if rest.startswith("]"):
            rest = rest[1:]
        return Node(items, line, col), rest
    if text[0] in "\"'":
        end = text.find(text[0], 1)
        if end == -1:
            return Node(text[1:], line, col), ""
        return Node(text[1:end], line, col), text[end + 1:]
    match = re.match(r"[^,\]}]+", text)
    scalar = match.group(0).strip() if match else text
    rest = text[match.end():] if match else ""
    return Node(_unquote(scalar), line, col), rest


# ----------------------------------------------------------
# Quantities
# ----------------------------------------------------------
_BINARY_SUFFIXES = {"Ki": 1024, "Mi": 1024 ** 2,
                    "Gi": 1024 ** 3, "Ti": 1024 ** 4,
                    "Pi": 1024 ** 5, "Ei": 1024 ** 6}
_DECIMAL_SUFFIXES = {"K": 1000, "M": 1000 ** 2,
                     "G": 1000 ** 3, "T": 1000 ** 4,
                     "P": 1000 ** 5, "E": 1000 ** 6,
                     "k": 1000}


def _parse_quantity(text):
    """(value, suffix) for a k8s quantity, or None.

    Memory comes back in bytes, cpu in cores; the caller
    knows which it asked about. ``m`` is milli for both,
    which is the whole point of KT046/KT047.
    """
    if text is None:
        return None
    match = QUANTITY_RE.match(text.strip())
    if not match:
        return None
    number = float(match.group("num"))
    suffix = match.group("suffix")
    if suffix == "":
        return number, suffix
    if suffix == "m":
        return number / 1000.0, suffix
    if suffix == "n":
        return number / 1e9, suffix
    if suffix == "u":
        return number / 1e6, suffix
    if suffix in _BINARY_SUFFIXES:
        return number * _BINARY_SUFFIXES[suffix], suffix
    if suffix in _DECIMAL_SUFFIXES:
        return number * _DECIMAL_SUFFIXES[suffix], suffix
    return None


class _Resource(object):
    """One manifest document (or one item of a List)."""

    def __init__(self, node):
        self.node = node
        self.kind = node.child("kind").scalar() \
            if node.child("kind") else None
        self.api_version = node.child("apiVersion").scalar() \
            if node.child("apiVersion") else None
        self.metadata = node.child("metadata")
        self.name = None
        self.namespace = None
        if self.metadata is not None:
            name = self.metadata.child("name")
            self.name = name.scalar() if name else None
            ns = self.metadata.child("namespace")
            self.namespace = ns.scalar() if ns else None
        self.spec = node.child("spec")

    def label(self):
        if self.kind and self.name:
            return "%s %r" % (self.kind, self.name)
        return self.kind or "this document"


class _PodSpec(object):
    """A pod spec and the labels its pods will carry."""

    def __init__(self, resource, spec, labels, template_node):
        self.resource = resource
        self.spec = spec            # Node or None
        self.labels = labels        # dict str -> Node
        self.template = template_node

    def containers(self, kinds=("containers",)):
        out = []
        if self.spec is None:
            return out
        for key in kinds:
            node = self.spec.child(key)
            if node is not None:
                for item in node.items():
                    out.append((key, item))
        return out

    def all_containers(self):
        return self.containers(
            ("containers", "initContainers",
             "ephemeralContainers"))


def _looks_like_secret(name, value):
    """A literal credential-shaped name/value pair."""
    if not name or not value:
        return False
    if _templated(value) or value.startswith("<") or \
            value.startswith("/") or \
            value.lower() in ("true", "false"):
        return False
    upper = name.upper()
    if upper.endswith(("_FILE", "_PATH", "_DIR", "_URL",
                       "_NAME", "_ID")):
        return False
    return bool(SECRET_NAME_RE.search(name))


_CRON_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_CRON_NAMES = (
    {},
    {},
    {},
    {name: i + 1 for i, name in enumerate(
        ("JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL",
         "AUG", "SEP", "OCT", "NOV", "DEC"))},
    {name: i for i, name in enumerate(
        ("SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"))},
)
_CRON_DESCRIPTORS = {"@yearly", "@annually", "@monthly",
                     "@weekly", "@daily", "@midnight",
                     "@hourly"}


def _cron_problem(text):
    """Why a CronJob schedule is invalid, or None."""
    if text in _CRON_DESCRIPTORS:
        return None
    fields = text.split()
    if len(fields) != 5:
        return "it has %d field(s), not five" % len(fields)
    for index, field in enumerate(fields):
        low, high = _CRON_RANGES[index]
        names = _CRON_NAMES[index]
        for part in field.split(","):
            base, slash, step = part.partition("/")
            if slash and (not step.isdigit() or
                          int(step) == 0):
                return "step %r is not a positive number" % part
            if base == "*":
                continue
            bounds = base.split("-")
            if len(bounds) > 2:
                return "%r is not a valid range" % part
            for bound in bounds:
                if bound.upper() in names:
                    continue
                if not bound.isdigit():
                    return "%r is not a number or name" % bound
                if not low <= int(bound) <= high:
                    return ("%s is outside %d-%d for field %d"
                            % (bound, low, high, index + 1))
    return None


def _probe_handler(probe):
    """Normalized probe handler, timing fields excluded."""
    for handler in ("httpGet", "tcpSocket", "exec", "grpc"):
        node = probe.child(handler)
        if node is None:
            continue
        return (handler, _normalize(node))
    return None


def _normalize(node):
    if isinstance(node.value, dict):
        return tuple(sorted(
            (key, _normalize(value))
            for key, value in node.value.items()))
    if isinstance(node.value, list):
        return tuple(_normalize(item) for item in node.value)
    return node.scalar()


class _Scanner(object):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        self.raw_lines = text.splitlines()
        parser = _Parser(self.raw_lines)
        self.duplicates = parser.duplicates
        self.resources = []
        for doc in parser.documents:
            self._collect(doc)
        self.pod_specs = []
        for resource in self.resources:
            pod = self._pod_spec_of(resource)
            if pod is not None:
                self.pod_specs.append(pod)

    def _collect(self, doc):
        if not isinstance(doc.value, dict):
            self.resources.append(_Resource(doc))
            return
        kind = doc.child("kind")
        if kind is not None and kind.scalar() == "List":
            items = doc.child("items")
            if items is not None and items.items():
                for item in items.items():
                    if isinstance(item.value, dict):
                        self.resources.append(_Resource(item))
                return
        self.resources.append(_Resource(doc))

    def _pod_spec_of(self, resource):
        kind = resource.kind
        node = resource.node
        if kind == "Pod":
            labels = {}
            if resource.metadata is not None:
                lab = resource.metadata.child("labels")
                if lab is not None:
                    labels = lab.mapping()
            return _PodSpec(resource, resource.spec, labels,
                            node)
        template = None
        if kind in TEMPLATE_KINDS:
            template = node.child("spec", "template")
        elif kind == "CronJob":
            template = node.child(
                "spec", "jobTemplate", "spec", "template")
        elif kind == "PodTemplate":
            template = node.child("template")
        elif resource.spec is not None:
            # A custom controller with the usual shape.
            candidate = node.child("spec", "template")
            if candidate is not None and candidate.child(
                    "spec", "containers") is not None:
                template = candidate
        if template is None:
            return None
        labels = {}
        lab = template.child("metadata", "labels")
        if lab is not None:
            labels = lab.mapping()
        return _PodSpec(resource, template.child("spec"),
                        labels, template)

    def add(self, line, col, code, message, severity=None):
        self.findings.append(Finding(
            file=self.filename, line=line, col=col,
            severity=severity or SEVERITIES[code], code=code,
            rule=RULES[code], message=message))

    def add_node(self, node, code, message, severity=None):
        if node is None:
            self.add(1, 0, code, message, severity)
        else:
            self.add(node.line, node.col, code, message,
                     severity)

    # ------------------------------------------------------
    # Main pass
    # ------------------------------------------------------
    def run(self):
        self._check_structure()
        self._check_duplicates()
        for resource in self.resources:
            self._check_resource(resource)
        for pod in self.pod_specs:
            self._check_pod_spec(pod)
        self._check_cross_references()
        self.findings.sort(key=lambda f: (f.line, f.col, f.code))
        return self.findings

    # KT001
    def _check_structure(self):
        for i, raw in enumerate(self.raw_lines):
            leading = raw[:len(raw) - len(raw.lstrip())]
            if "\t" in leading and raw.strip():
                self.add(
                    i + 1, 0, "KT001",
                    "tab character in indentation: YAML "
                    "forbids tabs for indentation, so kubectl "
                    "and the API server reject the manifest "
                    "(or a parser reads the block at a "
                    "different depth than you see). Replace "
                    "the tab with spaces")
                break
        if not self.resources:
            self.add(
                1, 0, "KT001",
                "no Kubernetes resources found: a manifest "
                "document needs apiVersion, kind and "
                "metadata. If this is a Helm template or a "
                "kustomize patch rather than a manifest, "
                "this tool is the wrong check for it")
            return
        for resource in self.resources:
            node = resource.node
            if not isinstance(node.value, dict):
                self.add_node(
                    node, "KT001",
                    "this document is not a mapping, so it is "
                    "not a Kubernetes resource: each document "
                    "needs apiVersion, kind and metadata, "
                    "separated from the next by ---")
                continue
            missing = []
            if not resource.api_version:
                missing.append("apiVersion")
            if not resource.kind:
                missing.append("kind")
            if missing:
                self.add_node(
                    node, "KT001",
                    "document has no %s: kubectl cannot tell "
                    "what this is meant to be and rejects it, "
                    "and in a multi-document file the rest "
                    "still applies, so the failure is easy to "
                    "miss. Add the missing field(s), or "
                    "delete the document if it is a leftover "
                    "fragment" % " or ".join(missing))
                continue
            if resource.kind == "List":
                continue
            meta = resource.metadata
            has_name = meta is not None and (
                meta.child("name") is not None or
                meta.child("generateName") is not None)
            if not has_name:
                self.add_node(
                    meta or node, "KT001",
                    "%s has no metadata.name (or "
                    "generateName): the API server requires "
                    "one for almost every kind and rejects "
                    "the object. Give it a name; it is also "
                    "what selectors, backends and kubectl "
                    "output refer to" % resource.label())

    # KT040
    def _check_duplicates(self):
        for key, line, first in self.duplicates:
            self.add(
                line, 0, "KT040",
                "duplicate key %r in one mapping (first "
                "defined on line %d): YAML parsers keep one "
                "of the two, usually the last, so the "
                "earlier value is silently ignored and the "
                "applied object does not match the top of "
                "the block. Delete or merge the two "
                "definitions" % (key, first))

    # ------------------------------------------------------
    # Per-resource checks
    # ------------------------------------------------------
    def _check_resource(self, resource):
        self._check_api_version(resource)
        self._check_metadata(resource)
        kind = resource.kind
        if kind in ("Deployment", "ReplicaSet", "StatefulSet"):
            self._check_replicas_and_strategy(resource)
        elif kind == "Service":
            self._check_service(resource)
        elif kind == "Ingress":
            self._check_ingress(resource)
        elif kind in ("Role", "ClusterRole"):
            self._check_rbac_rules(resource)
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            self._check_role_binding(resource)
        elif kind == "CronJob":
            self._check_cronjob(resource)
        elif kind == "HorizontalPodAutoscaler":
            self._check_hpa(resource)
        elif kind == "NetworkPolicy":
            self._check_network_policy(resource)
        elif kind == "PodDisruptionBudget":
            self._check_pdb(resource)
        elif kind == "ConfigMap":
            self._check_configmap(resource)
        elif kind == "Secret":
            self._check_secret(resource)
        elif kind == "ServiceAccount":
            self._check_service_account(resource)
        if kind in TEMPLATE_KINDS or kind == "CronJob":
            self._check_selector(resource)

    # KT039
    def _check_api_version(self, resource):
        api = resource.api_version
        if not api or _templated(api):
            return
        hit = DEPRECATED_APIS.get((api, resource.kind)) or \
            DEPRECATED_APIS.get((api, None))
        if hit is None:
            return
        replacement, note = hit
        node = resource.node.child("apiVersion")
        self.add_node(
            node, "KT039",
            "apiVersion %s for %s was %s: a current API "
            "server answers 'no matches for kind' and the "
            "object is not created, while older documents "
            "in the same file still apply. Migrate to %s; "
            "the fields usually carry over, but selectors "
            "and backend shapes changed for some kinds, so "
            "check the new schema rather than only swapping "
            "the version string"
            % (api, resource.kind or "this kind", note,
               replacement))

    # KT021, KT022, KT041
    def _check_metadata(self, resource):
        kind = resource.kind
        if kind is None or kind == "List":
            return
        meta = resource.metadata
        name_node = meta.child("name") if meta else None
        if resource.name and not _templated(resource.name):
            # Namespaces and Services are DNS labels (63
            # chars); most other names are DNS subdomains.
            if kind in ("Namespace", "Service"):
                ok = len(resource.name) <= 63 and \
                    DNS_LABEL_RE.match(resource.name)
                shape = ("a DNS label: lowercase letters, "
                         "digits and '-', at most 63 "
                         "characters")
            else:
                ok = len(resource.name) <= 253 and \
                    DNS_SUBDOMAIN_RE.match(resource.name)
                shape = ("a DNS subdomain: lowercase letters, "
                         "digits, '-' and '.', starting and "
                         "ending with a letter or digit")
            if not ok:
                self.add_node(
                    name_node, "KT041",
                    "%s name %r is not valid: Kubernetes "
                    "names must be %s, so the API server "
                    "rejects the object outright. Underscores "
                    "and uppercase are the usual culprits, "
                    "often copied from a Docker Compose or "
                    "Terraform name. Rename it (and anything "
                    "that references it) in lowercase with "
                    "hyphens" % (kind, resource.name, shape))
        if resource.namespace and \
                not _templated(resource.namespace):
            ns_node = meta.child("namespace") if meta else None
            if resource.namespace == "default":
                self.add_node(
                    ns_node, "KT021",
                    "%s is explicitly in the default "
                    "namespace: everything lands there "
                    "together, so one team's ResourceQuota, "
                    "NetworkPolicy or accidental "
                    "'kubectl delete' reaches another team's "
                    "workloads, and nothing can be cleaned up "
                    "by deleting a namespace. Put it in a "
                    "namespace named for the app or team"
                    % resource.label())
            elif not DNS_LABEL_RE.match(resource.namespace) \
                    or len(resource.namespace) > 63:
                self.add_node(
                    ns_node, "KT041",
                    "namespace %r is not a valid DNS label "
                    "(lowercase letters, digits and '-', at "
                    "most 63 characters): the API server "
                    "rejects the object. Fix the spelling; "
                    "underscores and uppercase are the usual "
                    "cause" % resource.namespace)
        elif kind in NAMESPACED_KINDS:
            self.add_node(
                meta or resource.node, "KT022",
                "%s sets no namespace, so it lands in "
                "whatever namespace the applying context "
                "points at, usually default: the same file "
                "applied by two people (or by CI and by "
                "hand) can create two copies in two places, "
                "and a Service selector then matches "
                "nothing. Set metadata.namespace explicitly, "
                "or make sure your tooling (kustomize, "
                "Helm) always sets it" % resource.label(),
                severity="info")

    # KT018, KT019
    def _check_replicas_and_strategy(self, resource):
        spec = resource.spec
        if spec is None:
            return
        replicas_node = spec.child("replicas")
        replicas = _as_int(replicas_node)
        if replicas == 1:
            self.add_node(
                replicas_node, "KT018",
                "%s runs a single replica: every rollout, "
                "node drain and pod eviction is downtime, "
                "and a crashed pod is an outage until it "
                "restarts. Run at least two (three if a "
                "PodDisruptionBudget must also hold), or "
                "accept the downtime deliberately for a "
                "batch-like workload" % resource.label(),
                severity="info")
        strategy = spec.child("strategy")
        if strategy is None:
            return
        type_node = strategy.child("type")
        if type_node is not None and \
                type_node.scalar() == "Recreate":
            self.add_node(
                type_node, "KT019",
                "strategy Recreate kills every old pod "
                "before starting new ones, so each deploy "
                "is a window with zero endpoints and "
                "clients see connection refused. Use "
                "RollingUpdate unless the app genuinely "
                "cannot run two versions at once (a "
                "singleton writer, an unshared volume), "
                "and say so in a comment if it cannot")
        rolling = strategy.child("rollingUpdate")
        if rolling is None:
            return
        unavailable = rolling.child("maxUnavailable")
        surge = rolling.child("maxSurge")
        unavail_text = unavailable.scalar() \
            if unavailable else None
        surge_text = surge.scalar() if surge else None
        if unavail_text == "100%" or (
                replicas and unavail_text and
                unavail_text.isdigit() and
                int(unavail_text) >= replicas):
            self.add_node(
                unavailable, "KT019",
                "maxUnavailable %s lets a rollout take "
                "every replica down at once, which is "
                "Recreate with extra steps: the Service "
                "has no ready endpoints mid-deploy. Use a "
                "small number or percentage (25%% is the "
                "default) so capacity survives the rollout"
                % unavail_text)
        elif unavail_text in ("0", "0%") and \
                surge_text in ("0", "0%"):
            self.add_node(
                unavailable, "KT019",
                "maxUnavailable and maxSurge are both 0, "
                "so a rollout can neither add nor remove a "
                "pod: the API server rejects the Deployment "
                "as invalid. Give one of them room, "
                "typically maxSurge: 1 with "
                "maxUnavailable: 0 for a no-downtime "
                "rollout", severity="error")

    # KT042
    def _check_selector(self, resource):
        if resource.kind not in TEMPLATE_KINDS:
            return
        spec = resource.spec
        if spec is None:
            return
        selector = spec.child("selector")
        pod = self._pod_spec_of(resource)
        labels = pod.labels if pod else {}
        if selector is None:
            if resource.kind != "Job":
                self.add_node(
                    spec, "KT042",
                    "%s has no spec.selector: apps/v1 "
                    "requires one, it must match the pod "
                    "template labels, and it is immutable "
                    "after creation, so the API server "
                    "rejects the object. Add a selector whose "
                    "matchLabels are a subset of "
                    "template.metadata.labels"
                    % resource.label(), severity="error")
            return
        match = selector.child("matchLabels")
        if match is None or not match.mapping():
            return
        mismatched = []
        for key, value_node in match.mapping().items():
            want = value_node.scalar()
            have_node = labels.get(key)
            have = have_node.scalar() if have_node else None
            if have != want:
                mismatched.append("%s=%s" % (key, want))
        if mismatched:
            self.add_node(
                match, "KT042",
                "%s selector matchLabels (%s) are not all "
                "present with those values in the pod "
                "template labels: the API server rejects "
                "apps/v1 workloads whose selector does not "
                "match the template, and where it does not "
                "reject (older APIs), the controller adopts "
                "no pods and creates new ones forever. "
                "Make matchLabels a subset of "
                "template.metadata.labels, and remember the "
                "selector is immutable, so changing it "
                "means recreating the %s"
                % (resource.label(), ", ".join(mismatched),
                   resource.kind))


    # KT020
    def _check_service(self, resource):
        spec = resource.spec
        if spec is None:
            return
        type_node = spec.child("type")
        if type_node is not None and \
                type_node.scalar() == "NodePort":
            self.add_node(
                type_node, "KT020",
                "Service type NodePort opens the same high "
                "port (30000-32767) on every node in the "
                "cluster, including nodes that run no pod "
                "for it, and the port is reachable from "
                "anywhere the node is: it bypasses the "
                "ingress and its TLS, auth and rate limits. "
                "Use ClusterIP behind an Ingress, or "
                "LoadBalancer if it truly needs its own "
                "address; keep NodePort for local clusters "
                "and bare-metal setups with no other option")

    # KT027, KT028
    def _check_ingress(self, resource):
        spec = resource.spec
        if spec is not None:
            tls = spec.child("tls")
            has_tls = tls is not None and bool(tls.items())
            rules = spec.child("rules")
            if rules is not None and rules.items() and \
                    not has_tls:
                self.add_node(
                    spec, "KT027",
                    "Ingress %r has rules but no tls: "
                    "section, so it serves plain HTTP: "
                    "credentials, cookies and session tokens "
                    "cross the network in clear, and browsers "
                    "mark the site not secure. Add spec.tls "
                    "with the hosts and a secretName (cert-"
                    "manager can fill it), or confirm this "
                    "host is internal-only and TLS terminates "
                    "in front of the ingress"
                    % (resource.name or ""))
        meta = resource.metadata
        annotations = meta.child("annotations") if meta else None
        if annotations is not None:
            for key, value_node in annotations.mapping().items():
                lowered = key.lower()
                if "nginx" in lowered and \
                        lowered.endswith("-snippet"):
                    self.add_node(
                        value_node, "KT028",
                        "annotation %r injects raw nginx "
                        "configuration: snippet annotations "
                        "are a known ingress-nginx escape "
                        "hatch (CVE-2021-25742 and friends), "
                        "anyone who can edit this Ingress can "
                        "often read other namespaces' secrets "
                        "through the controller, and newer "
                        "ingress-nginx versions disable "
                        "snippets by default so the config "
                        "silently stops applying. Use a "
                        "supported annotation, a ConfigMap "
                        "setting, or move the logic into the "
                        "app" % key)

    # KT025
    def _check_rbac_rules(self, resource):
        rules = resource.node.child("rules")
        if rules is None:
            return
        for rule in rules.items():
            wild = []
            for field in ("verbs", "resources", "apiGroups",
                          "nonResourceURLs"):
                node = rule.child(field)
                if node is None:
                    continue
                values = [item.scalar() for item in node.items()]
                if "*" in values:
                    wild.append(field)
            if wild:
                self.add_node(
                    rule, "KT025",
                    "%s grants wildcard %s: '*' means every "
                    "current and future value, so a rule "
                    "written for today's API also covers "
                    "tomorrow's, and verbs '*' includes "
                    "delete, escalate and impersonate where "
                    "they exist. List the exact verbs and "
                    "resources the workload uses; if this is "
                    "a controller that genuinely needs broad "
                    "access, scope it to a namespace with a "
                    "Role instead of a ClusterRole"
                    % (resource.label(), ", ".join(wild)))

    # KT026
    def _check_role_binding(self, resource):
        role_ref = resource.node.child("roleRef")
        if role_ref is None:
            return
        name = role_ref.child("name")
        if name is not None and name.scalar() == "cluster-admin":
            self.add_node(
                name, "KT026",
                "%s binds cluster-admin, which is "
                "unrestricted access to the whole cluster "
                "including reading every Secret and "
                "escalating further: whoever holds these "
                "credentials owns the cluster, and a "
                "compromised pod with this service account "
                "is a full cluster compromise. Bind a Role "
                "with the specific verbs and resources "
                "actually needed, in the namespace that "
                "needs them" % resource.label())

    # KT034, KT035
    def _check_cronjob(self, resource):
        spec = resource.spec
        if spec is None:
            return
        policy = spec.child("concurrencyPolicy")
        if policy is not None and policy.scalar() == "Allow":
            self.add_node(
                policy, "KT034",
                "concurrencyPolicy Allow (also the "
                "default) lets a slow run overlap the next "
                "scheduled one: two copies of a backup, "
                "report or migration then write at once, "
                "which is how 'the job ran twice' corrupts "
                "data. Use Forbid if runs must not overlap, "
                "or Replace if only the newest matters; "
                "keep Allow only when the job is safe to "
                "run concurrently with itself",
                severity="info")
        schedule = spec.child("schedule")
        if schedule is None or not schedule.scalar():
            return
        text = schedule.scalar().strip()
        if _templated(text):
            return
        problem = _cron_problem(text)
        if problem:
            self.add_node(
                schedule, "KT035",
                "CronJob schedule %r is invalid (%s): the "
                "API server rejects the CronJob, so the "
                "job never runs at all, and a schedule "
                "that is merely wrong (day-of-week "
                "numbering, UTC versus local time) runs "
                "at a time nobody expects. CronJob "
                "schedules are five fields, minute hour "
                "day-of-month month day-of-week, in the "
                "controller's timezone (UTC unless "
                "spec.timeZone is set)"
                % (text, problem))

    # KT036
    def _check_hpa(self, resource):
        spec = resource.spec
        if spec is None:
            return
        min_node = spec.child("minReplicas")
        max_node = spec.child("maxReplicas")
        minimum = _as_int(min_node)
        maximum = _as_int(max_node)
        if minimum is None or maximum is None:
            return
        if minimum == maximum:
            self.add_node(
                max_node, "KT036",
                "HorizontalPodAutoscaler minReplicas and "
                "maxReplicas are both %d, so the replica "
                "count can never move: the HPA still "
                "overwrites spec.replicas on the target "
                "(fighting anyone who scales by hand or "
                "from Git), but it cannot react to load. "
                "Give it a range, or delete the HPA and "
                "set replicas on the workload directly"
                % minimum)
        elif minimum > maximum:
            self.add_node(
                max_node, "KT036",
                "HorizontalPodAutoscaler minReplicas %d "
                "is greater than maxReplicas %d: the API "
                "server rejects the HPA as invalid, so "
                "nothing scales. Swap or fix the bounds"
                % (minimum, maximum), severity="error")

    # KT037
    def _check_network_policy(self, resource):
        spec = resource.spec
        if spec is None:
            return
        for direction, peer_key in (("ingress", "from"),
                                    ("egress", "to")):
            rules = spec.child(direction)
            if rules is None:
                continue
            for rule in rules.items():
                if not isinstance(rule.value, dict):
                    continue
                peers = rule.child(peer_key)
                if peers is None:
                    self.add_node(
                        rule, "KT037",
                        "NetworkPolicy %s rule has no %s:, "
                        "so it allows %s traffic %s "
                        "everywhere (the ports list only "
                        "narrows which ports): a policy that "
                        "looks restrictive in review is "
                        "allow-all in effect. Add %s: with "
                        "the podSelector, namespaceSelector "
                        "or ipBlock that should be allowed, "
                        "or delete the rule if allow-all is "
                        "really intended"
                        % (direction, peer_key, direction,
                           "from" if direction == "ingress"
                           else "to", peer_key))
                    continue
                for peer in peers.items():
                    cidr = peer.child("ipBlock", "cidr")
                    if cidr is not None and cidr.scalar() in (
                            "0.0.0.0/0", "::/0"):
                        self.add_node(
                            cidr, "KT037",
                            "NetworkPolicy %s rule allows "
                            "ipBlock %s, which is the whole "
                            "internet: any pod that can route "
                            "here, and anything outside the "
                            "cluster that can reach the pod "
                            "network, is allowed. Narrow the "
                            "CIDR to the ranges that need "
                            "access, and remember an except: "
                            "list rarely makes 0.0.0.0/0 safe"
                            % (direction, cidr.scalar()))

    # KT054
    def _check_pdb(self, resource):
        spec = resource.spec
        if spec is None:
            return
        minimum = spec.child("minAvailable")
        maximum = spec.child("maxUnavailable")
        if minimum is not None and \
                minimum.scalar() == "100%":
            self.add_node(
                minimum, "KT054",
                "PodDisruptionBudget minAvailable 100% "
                "forbids every voluntary disruption: node "
                "drains, cluster upgrades and autoscaler "
                "scale-downs stall forever waiting for a "
                "pod they may not evict, and someone "
                "eventually force-deletes through it. Use "
                "maxUnavailable: 1 (or a percentage below "
                "100) so one pod at a time can move")
        if maximum is not None and \
                maximum.scalar() in ("0", "0%"):
            self.add_node(
                maximum, "KT054",
                "PodDisruptionBudget maxUnavailable %s "
                "forbids every voluntary disruption: node "
                "drains and cluster upgrades stall "
                "forever, and the PDB gets force-deleted "
                "through at the worst moment. Allow at "
                "least one pod to be unavailable, and run "
                "enough replicas for that to be safe"
                % maximum.scalar())

    # KT023 (ConfigMap half)
    def _check_configmap(self, resource):
        data = resource.node.child("data")
        if data is None:
            return
        for key, value_node in data.mapping().items():
            value = value_node.scalar()
            if _looks_like_secret(key, value):
                self.add_node(
                    value_node, "KT023",
                    "ConfigMap %r holds a literal value "
                    "for %r: ConfigMaps are readable by "
                    "anyone with get configmaps in the "
                    "namespace, are not encrypted at rest "
                    "by default, and this value is now in "
                    "git history. Move it to a Secret "
                    "(ideally from an external secrets "
                    "store), reference it with secretKeyRef "
                    "or envFrom, and rotate the exposed "
                    "value" % (resource.name or "", key))

    # KT023 (Secret half)
    def _check_secret(self, resource):
        for field in ("stringData", "data"):
            node = resource.node.child(field)
            if node is None or not node.mapping():
                continue
            keys = [k for k, v in node.mapping().items()
                    if v.scalar() and
                    not _templated(v.scalar())]
            if not keys:
                continue
            if field == "stringData":
                detail = ("stringData is plain text in the "
                          "file, exactly as readable as a "
                          "ConfigMap")
            else:
                detail = ("data: is base64, which is an "
                          "encoding anyone can decode, not "
                          "encryption")
            self.add_node(
                node, "KT023",
                "Secret %r carries literal values (%s) in "
                "the manifest: %s, and the values live in "
                "git history forever even after the file "
                "is edited. Create the Secret from an "
                "external store (external-secrets, Sealed "
                "Secrets, SOPS) or out of band, keep only "
                "the reference in git, and rotate anything "
                "already committed"
                % (resource.name or "", ", ".join(keys[:3]),
                   detail))
            return

    # KT024 (ServiceAccount half)
    def _check_service_account(self, resource):
        node = resource.node.child("automountServiceAccountToken")
        if _is_true(node):
            self.add_node(
                node, "KT024",
                "ServiceAccount %r sets "
                "automountServiceAccountToken: true, so "
                "every pod using it gets a Kubernetes API "
                "token mounted at "
                "/var/run/secrets/kubernetes.io: a "
                "compromised container can then call the "
                "API with this account's permissions. Set "
                "it false here and opt in per pod only "
                "where the workload really talks to the "
                "API" % (resource.name or ""))

    # ------------------------------------------------------
    # Pod spec checks
    # ------------------------------------------------------
    def _check_pod_spec(self, pod):
        resource = pod.resource
        spec = pod.spec
        # KT045
        if pod.labels is not None and \
                "app" not in pod.labels and \
                "app.kubernetes.io/name" not in pod.labels:
            self.add_node(
                pod.template, "KT045",
                "pods from %s carry no app or "
                "app.kubernetes.io/name label: selectors, "
                "Service matching, dashboards and "
                "'kubectl get pods -l app=...' all key off "
                "that label, so these pods are the ones "
                "nobody can find during an incident. Add "
                "app: <name> to the pod template labels "
                "(and to the selector, if it is not set "
                "yet)" % resource.label(), severity="info")
        if spec is None:
            return
        self._check_pod_level(pod)
        volumes = {}
        volumes_node = spec.child("volumes")
        if volumes_node is not None:
            for volume in volumes_node.items():
                name = volume.child("name")
                if name is not None and name.scalar():
                    volumes[name.scalar()] = volume
        mounts = {}   # volume name -> [(container, mount)]
        for _kind, container in pod.all_containers():
            mounts_node = container.child("volumeMounts")
            if mounts_node is not None:
                for mount in mounts_node.items():
                    name = mount.child("name")
                    if name is not None and name.scalar():
                        mounts.setdefault(
                            name.scalar(), []).append(
                                (container, mount))
        self._check_volumes(pod, volumes, mounts)
        for kind, container in pod.all_containers():
            self._check_container(pod, kind, container,
                                  volumes)

    # KT009, KT010, KT017, KT024, KT031, KT032, KT033, KT050
    def _check_pod_level(self, pod):
        spec = pod.spec
        resource = pod.resource
        if _is_true(spec.child("hostNetwork")):
            self.add_node(
                spec.child("hostNetwork"), "KT009",
                "hostNetwork: true puts the pod in the "
                "node's network namespace: it binds node "
                "ports directly (colliding with node "
                "services), sees node-local traffic and "
                "metadata endpoints, and NetworkPolicies "
                "no longer isolate it. Remove it unless "
                "this is a node agent (CNI, monitoring) "
                "that exists to watch the node")
        for field in ("hostPID", "hostIPC"):
            if _is_true(spec.child(field)):
                self.add_node(
                    spec.child(field), "KT010",
                    "%s: true shares the node's %s "
                    "namespace with the pod: processes in "
                    "the container can see (and with ptrace "
                    "or signals, interfere with) every "
                    "process on the node, including other "
                    "tenants' pods and the kubelet. Remove "
                    "it unless this is a node debugging or "
                    "monitoring agent"
                    % (field, "PID" if field == "hostPID"
                       else "IPC"))
        if _is_true(spec.child("shareProcessNamespace")):
            self.add_node(
                spec.child("shareProcessNamespace"), "KT033",
                "shareProcessNamespace: true makes every "
                "container in the pod see and signal the "
                "others' processes: a sidecar compromise "
                "becomes a main-container compromise, and "
                "the usual container isolation story no "
                "longer holds inside the pod. Keep it only "
                "for deliberate debugging sidecars")
        grace = spec.child("terminationGracePeriodSeconds")
        if _as_int(grace) == 0:
            self.add_node(
                grace, "KT017",
                "terminationGracePeriodSeconds: 0 means "
                "SIGKILL immediately when the pod is "
                "deleted: in-flight requests are cut, "
                "connections are not drained, and nothing "
                "flushes or checkpoints. Give the app time "
                "to shut down (30s is the default) and "
                "make sure it handles SIGTERM")
        automount = spec.child("automountServiceAccountToken")
        if _is_true(automount):
            self.add_node(
                automount, "KT024",
                "automountServiceAccountToken: true "
                "mounts a Kubernetes API token into every "
                "container in the pod at "
                "/var/run/secrets/kubernetes.io: a "
                "compromised container can call the API "
                "with the pod's service account "
                "permissions. Set it false unless the "
                "workload itself talks to the Kubernetes "
                "API (most web apps do not)")
        restart = spec.child("restartPolicy")
        restart_value = restart.scalar() if restart else None
        if restart_value and not _templated(restart_value):
            if resource.kind in ("Deployment", "StatefulSet",
                                 "DaemonSet", "ReplicaSet") \
                    and restart_value != "Always":
                self.add_node(
                    restart, "KT050",
                    "restartPolicy %s in a %s pod template: "
                    "controllers that keep pods running "
                    "require Always, and the API server "
                    "rejects the template. Remove the field "
                    "(Always is the default) or use a Job "
                    "if the work is meant to finish"
                    % (restart_value, resource.kind))
            elif resource.kind in ("Job", "CronJob") and \
                    restart_value == "Always":
                self.add_node(
                    restart, "KT050",
                    "restartPolicy Always in a %s: jobs "
                    "must be able to finish, so the API "
                    "server rejects Always here. Use Never "
                    "(a fresh pod per retry) or OnFailure "
                    "(restart in place)" % resource.kind)
        # Seccomp: pod-level or any container-level profile.
        pod_sec = spec.child("securityContext")
        profile = pod_sec.child("seccompProfile") \
            if pod_sec else None
        profile_type = profile.child("type") if profile else None
        if profile_type is not None and \
                profile_type.scalar() == "Unconfined":
            self.add_node(
                profile_type, "KT031",
                "seccompProfile Unconfined disables "
                "syscall filtering for the pod: a "
                "compromised container keeps the full "
                "host syscall surface, including the ones "
                "kernel exploits usually need. Use "
                "RuntimeDefault, which blocks the "
                "dangerous syscalls almost nothing needs")
        elif profile is None:
            container_has = False
            for _kind, container in pod.all_containers():
                sec = container.child("securityContext")
                if sec is not None and \
                        sec.child("seccompProfile") is not None:
                    container_has = True
                    break
            if not container_has and pod.all_containers():
                self.add_node(
                    spec, "KT032",
                    "no seccompProfile on the pod or its "
                    "containers, so the runtime default "
                    "depends on cluster configuration "
                    "rather than this manifest: on clusters "
                    "without a default, containers run "
                    "Unconfined with the full host syscall "
                    "surface. Set "
                    "securityContext.seccompProfile.type: "
                    "RuntimeDefault on the pod spec",
                    severity="info")

    # KT011, KT029, KT030, KT051
    def _check_volumes(self, pod, volumes, mounts):
        for name, volume in volumes.items():
            hostpath = volume.child("hostPath")
            if hostpath is not None:
                path_node = hostpath.child("path")
                path = path_node.scalar() if path_node else ""
                sensitive = path in ("/",) or any(
                    path == prefix or
                    path.startswith(prefix + "/")
                    for prefix in SENSITIVE_HOSTPATHS[1:])
                self.add_node(
                    path_node or hostpath, "KT011",
                    "hostPath volume %r mounts node path "
                    "%s into the pod: the pod reads and "
                    "(unless readOnly) writes the node's "
                    "own filesystem, the data differs per "
                    "node, and a path like /var/run or /etc "
                    "is most of the way to node compromise. "
                    "Use a PersistentVolumeClaim for data, "
                    "a ConfigMap/Secret for files, and keep "
                    "hostPath for node agents that exist to "
                    "watch the node"
                    % (name, path or "(unset)"),
                    severity="error" if sensitive else None)
            emptydir = volume.child("emptyDir")
            if emptydir is not None:
                dataish = bool(re.search(
                    r"data|db|database|storage|upload|"
                    r"persistent|state", name, re.I))
                mount_paths = []
                for _container, mount in mounts.get(name, []):
                    path = mount.child("mountPath")
                    if path is not None and path.scalar():
                        mount_paths.append(path.scalar())
                if any(re.match(
                        r"/(data|var/lib|srv|home)/?", p) or
                        p in ("/data",)
                        for p in mount_paths):
                    dataish = True
                if dataish:
                    self.add_node(
                        emptydir, "KT029",
                        "emptyDir volume %r looks like it "
                        "holds data (%s), but emptyDir lives "
                        "and dies with the pod: a restart, "
                        "reschedule or node drain deletes "
                        "everything in it, silently. Use a "
                        "PersistentVolumeClaim for anything "
                        "that must survive the pod; keep "
                        "emptyDir for caches and scratch "
                        "space" % (name, ", ".join(
                            mount_paths) or "by its name"))
        for name, pairs in mounts.items():
            volume = volumes.get(name)
            for container, mount in pairs:
                if volume is None:
                    self.add_node(
                        mount.child("name") or mount, "KT051",
                        "volumeMount %r has no matching "
                        "entry in the pod's volumes: the "
                        "API server rejects the pod spec, so "
                        "the workload never starts. Add the "
                        "volume, or fix the name (a rename in "
                        "one place and not the other is the "
                        "usual cause)" % name)
                    continue
                subpath = mount.child("subPath")
                if subpath is not None and (
                        volume.child("configMap") is not None
                        or volume.child("secret") is not None):
                    source = "ConfigMap" if volume.child(
                        "configMap") is not None else "Secret"
                    self.add_node(
                        subpath, "KT030",
                        "volumeMount of %s volume %r uses "
                        "subPath, so the file is bind-mounted "
                        "once and never updates: when the %s "
                        "changes, kubelet refreshes the "
                        "volume but this container keeps the "
                        "old content until the pod restarts, "
                        "and the deploy looks successful. "
                        "Mount the whole volume (use items: "
                        "to pick keys) or restart the pods "
                        "when the %s changes"
                        % (source, name, source, source))


    def _check_container(self, pod, kind, container, volumes):
        name_node = container.child("name")
        name = name_node.scalar() if name_node else "?"
        self._check_image(container, name)
        self._check_container_security(pod, container, name)
        self._check_resources(container, name)
        self._check_env(container, name)
        self._check_ports(container, name)
        if kind == "containers" and \
                pod.resource.kind not in ("Job", "CronJob"):
            self._check_probes(container, name)

    # KT012
    def _check_image(self, container, name):
        image_node = container.child("image")
        image = image_node.scalar() if image_node else None
        if not image or _templated(image):
            return
        if "@" in image:
            return  # pinned by digest
        last = image.rsplit("/", 1)[-1]
        if ":" not in last:
            self.add_node(
                image_node, "KT012",
                "container %r image %r has no tag, which "
                "means :latest: the tag moves, so pods "
                "restarted at different times run "
                "different code, a rollback rolls back to "
                "whatever latest points at now, and "
                "imagePullPolicy defaults to Always. Pin "
                "an explicit version tag, or a digest "
                "(image@sha256:...) for full "
                "reproducibility" % (name, image))
        elif last.rsplit(":", 1)[-1] == "latest":
            self.add_node(
                image_node, "KT012",
                "container %r image %r uses the latest "
                "tag, which moves: pods restarted at "
                "different times run different code, a "
                "rollback rolls back to whatever latest "
                "points at now, and a bad push reaches "
                "production on the next restart with no "
                "manifest change. Pin an explicit version "
                "tag, or a digest (image@sha256:...) for "
                "full reproducibility" % (name, image))

    # KT002-KT008
    def _check_container_security(self, pod, container, name):
        sec = container.child("securityContext")
        pod_sec = pod.spec.child("securityContext") \
            if pod.spec else None

        def field(key):
            node = sec.child(key) if sec else None
            if node is None and pod_sec is not None:
                node = pod_sec.child(key)
            return node

        if sec is not None and _is_true(sec.child("privileged")):
            self.add_node(
                sec.child("privileged"), "KT002",
                "container %r is privileged: it gets every "
                "capability and access to host devices, "
                "which is effectively root on the node "
                "and a container escape is a formality. "
                "Drop privileged and add back only the "
                "specific capability or device the "
                "workload needs" % name)
        run_as_user = field("runAsUser")
        user_id = _as_int(run_as_user)
        if user_id == 0:
            self.add_node(
                run_as_user, "KT003",
                "runAsUser: 0 runs container %r as root: "
                "a compromised process starts with full "
                "control of the container filesystem and "
                "mounted volumes, and root in the "
                "container is one kernel or runtime bug "
                "from root on the node. Run as a non-root "
                "uid (and fix volume ownership with "
                "fsGroup instead of reaching for root)"
                % name)
        non_root = field("runAsNonRoot")
        if _is_false(non_root):
            self.add_node(
                non_root, "KT004",
                "runAsNonRoot: false explicitly allows "
                "container %r to run as root, removing "
                "the check that would catch an image "
                "whose USER is root: if the image changes, "
                "the pod silently becomes root. Set "
                "runAsNonRoot: true with a non-root "
                "runAsUser, or drop the field" % name)
        elif not _is_true(non_root) and user_id is None:
            self.add_node(
                container.child("name") or container,
                "KT005",
                "container %r does not set runAsNonRoot: "
                "true (on the container or the pod), so "
                "whether it runs as root depends on the "
                "image's USER, which a base-image update "
                "can change without touching this "
                "manifest. Set runAsNonRoot: true and a "
                "non-root runAsUser so the API server "
                "refuses a root image" % name, severity="info")
        if sec is not None and _is_true(
                sec.child("allowPrivilegeEscalation")):
            self.add_node(
                sec.child("allowPrivilegeEscalation"),
                "KT006",
                "allowPrivilegeEscalation: true on "
                "container %r lets a process gain more "
                "privileges than its parent (setuid "
                "binaries, file capabilities), which is "
                "the usual second step after a container "
                "compromise. Set it false; almost nothing "
                "outside sudo-style tools needs it" % name)
        read_only = sec.child("readOnlyRootFilesystem") \
            if sec else None
        if not _is_true(read_only):
            self.add_node(
                container.child("name") or container,
                "KT007",
                "container %r does not set "
                "readOnlyRootFilesystem: true, so a "
                "compromised process can write anywhere "
                "in the image filesystem, drop tools, and "
                "persist for the life of the pod. Set it "
                "true and mount emptyDir at the few paths "
                "the app really writes (/tmp, caches)" % name,
                severity="info")
        capabilities = sec.child("capabilities") if sec else None
        add = capabilities.child("add") if capabilities else None
        if add is not None:
            for item in add.items():
                cap = (item.scalar() or "").upper()
                if cap in ERROR_CAPABILITIES:
                    self.add_node(
                        item, "KT008",
                        "container %r adds capability %s: "
                        "%s is most of the way to host root "
                        "(mounting filesystems, reconfiguring "
                        "the network, or every capability at "
                        "once), so a container compromise is "
                        "a node compromise. Drop it and add "
                        "back only the narrow capability the "
                        "workload needs; NET_BIND_SERVICE is "
                        "the usual one people actually want"
                        % (name, cap, cap))
                elif cap in WARNING_CAPABILITIES:
                    self.add_node(
                        item, "KT008",
                        "container %r adds capability %s, "
                        "which widens what a compromised "
                        "process can do to other processes, "
                        "files or the network beyond the "
                        "container's own business. Keep it "
                        "only if the workload demonstrably "
                        "needs it, and prefer dropping ALL "
                        "and adding back the minimum"
                        % (name, cap), severity="warning")
        profile = sec.child("seccompProfile") if sec else None
        profile_type = profile.child("type") if profile else None
        if profile_type is not None and \
                profile_type.scalar() == "Unconfined":
            self.add_node(
                profile_type, "KT031",
                "container %r sets seccompProfile "
                "Unconfined, disabling syscall filtering: "
                "a compromised process keeps the full "
                "host syscall surface, including the ones "
                "kernel exploits usually need. Use "
                "RuntimeDefault" % name)

    # KT013, KT014, KT015, KT046, KT047
    def _check_resources(self, container, name):
        resources = container.child("resources")
        requests = resources.child("requests") \
            if resources else None
        limits = resources.child("limits") if resources else None

        def present(node, key):
            child = node.child(key) if node else None
            return child is not None and \
                child.scalar() not in (None, "")

        missing_requests = [key for key in ("cpu", "memory")
                            if not present(requests, key)]
        if missing_requests:
            self.add_node(
                requests or resources or
                container.child("name") or container,
                "KT013",
                "container %r sets no %s request: the "
                "scheduler packs pods by requests, so "
                "without them this pod is placed as if it "
                "used nothing, nodes overcommit, and under "
                "pressure it is among the first evicted "
                "(BestEffort/Burstable QoS). Set requests "
                "near real usage; they are also what the "
                "HPA percentages are computed from"
                % (name, " or ".join(missing_requests)))
        missing_limits = [key for key in ("cpu", "memory")
                          if not present(limits, key)]
        if missing_limits:
            self.add_node(
                limits or resources or
                container.child("name") or container,
                "KT014",
                "container %r sets no %s limit: a memory "
                "leak or a traffic spike can consume the "
                "whole node and get neighbours OOM-killed "
                "or evicted, and a CPU-bound loop starves "
                "everything beside it. Set limits (memory "
                "especially) so the blast radius is this "
                "container" % (name, " or ".join(
                    missing_limits)))
        for key in ("cpu", "memory", "ephemeral-storage"):
            req_node = requests.child(key) if requests else None
            lim_node = limits.child(key) if limits else None
            req = _parse_quantity(req_node.scalar()) \
                if req_node else None
            lim = _parse_quantity(lim_node.scalar()) \
                if lim_node else None
            if req and lim and req[0] > lim[0]:
                self.add_node(
                    req_node, "KT015",
                    "container %r %s request %s exceeds "
                    "its limit %s: the API server rejects "
                    "the pod spec as invalid, so the "
                    "workload never starts, and in a "
                    "multi-document apply the rest still "
                    "lands. Lower the request or raise the "
                    "limit; requests should reflect normal "
                    "usage, limits the ceiling"
                    % (name, key, req_node.scalar(),
                       lim_node.scalar()))
        for node in (requests, limits):
            if node is None:
                continue
            self._check_memory_quantity(
                node.child("memory"), name)
            self._check_cpu_quantity(node.child("cpu"), name)

    # KT046
    def _check_memory_quantity(self, node, name):
        if node is None or not node.scalar():
            return
        text = node.scalar().strip()
        if _templated(text):
            return
        match = QUANTITY_RE.match(text)
        if match and match.group("suffix") in (
                "MB", "GB", "KB", "TB", "mb", "gb", "kb"):
            self.add_node(
                node, "KT046",
                "memory %r is not a Kubernetes quantity: "
                "suffixes are Ki/Mi/Gi (binary) or K/M/G "
                "(decimal), so %s is rejected by the API "
                "server. Write %sMi if you meant "
                "mebibytes" % (text, match.group("suffix"),
                               match.group("num")),
                severity="error")
            return
        parsed = _parse_quantity(text)
        if parsed is None:
            return
        value, suffix = parsed
        if suffix == "m":
            self.add_node(
                node, "KT046",
                "memory %r uses the milli suffix, which "
                "for memory means thousandths of a byte: "
                "the container gets effectively no memory "
                "and is OOM-killed on startup. The m "
                "suffix belongs to cpu (500m); memory "
                "wants Mi or Gi, e.g. 512Mi" % text,
                severity="warning")
        elif suffix in ("K", "M", "G", "T", "P", "E", "k"):
            self.add_node(
                node, "KT046",
                "memory %r uses the decimal suffix %s, "
                "so it is %s bytes, about 5-7%% less "
                "than the %si value most people mean: "
                "the pod OOM-kills slightly earlier than "
                "the number suggests. Write %si for "
                "binary units (512Mi, 1Gi), which is what "
                "kubectl top and most dashboards report"
                % (text, suffix, format(int(value), ","),
                   suffix, text), severity="info")
        elif suffix == "" and 0 < value < 1024 * 1024:
            self.add_node(
                node, "KT046",
                "memory %r has no unit, so it is %s "
                "bytes, not megabytes: the container is "
                "OOM-killed almost immediately. Add a "
                "unit, e.g. %sMi" % (text, int(value), text),
                severity="warning")

    # KT047
    def _check_cpu_quantity(self, node, name):
        if node is None or not node.scalar():
            return
        text = node.scalar().strip()
        if _templated(text):
            return
        parsed = _parse_quantity(text)
        if parsed is None:
            return
        value, suffix = parsed
        if suffix == "" and value >= 16:
            self.add_node(
                node, "KT047",
                "cpu %r means %s whole cores, not "
                "millicores: no node has that much CPU "
                "to request, so the pod sits Pending (or "
                "the limit throttles nothing and means "
                "nothing). If you meant millicores write "
                "%sm; half a core is 500m or 0.5"
                % (text, text, text))

    # KT023 (env half), KT052
    def _check_env(self, container, name):
        env = container.child("env")
        if env is None:
            return
        seen = {}
        for item in env.items():
            var_node = item.child("name")
            var = var_node.scalar() if var_node else None
            if not var:
                continue
            if var in seen:
                self.add_node(
                    var_node, "KT052",
                    "environment variable %r is defined "
                    "twice in container %r (first on line "
                    "%d): Kubernetes keeps the last value, "
                    "so the earlier definition is dead text "
                    "that still looks authoritative in "
                    "review. Delete one of them"
                    % (var, name, seen[var]))
            else:
                seen[var] = var_node.line
            value_node = item.child("value")
            value = value_node.scalar() if value_node else None
            if value is not None and \
                    _looks_like_secret(var, value):
                self.add_node(
                    value_node, "KT023",
                    "container %r sets %s to a literal "
                    "value in the manifest: anyone who can "
                    "read the repository or describe the "
                    "pod has the credential, and it lives "
                    "in git history even after removal. Use "
                    "valueFrom.secretKeyRef against a "
                    "Secret managed outside git, and rotate "
                    "the exposed value" % (name, var))

    # KT038, KT049
    def _check_ports(self, container, name):
        ports = container.child("ports")
        if ports is None:
            return
        for port in ports.items():
            container_port = port.child("containerPort")
            number = _as_int(container_port)
            if number is not None and 0 < number < 1024:
                self.add_node(
                    container_port, "KT038",
                    "container %r declares containerPort "
                    "%d, a privileged port: binding below "
                    "1024 needs root or CAP_NET_BIND_SERVICE "
                    "on most runtimes, which fights "
                    "runAsNonRoot and dropped capabilities, "
                    "so the app either fails to start or "
                    "quietly runs privileged. Listen on a "
                    "high port (8080) and let the Service "
                    "map 80/443 to it" % (name, number),
                    severity="info")
            host_port = port.child("hostPort")
            host_number = _as_int(host_port)
            if host_number:
                self.add_node(
                    host_port, "KT049",
                    "container %r sets hostPort %d, which "
                    "binds that port on the node itself: "
                    "only one such pod fits per node, the "
                    "scheduler cannot pack replicas freely, "
                    "and the port is reachable on the node "
                    "address bypassing Services and "
                    "NetworkPolicies. Use a Service (and an "
                    "Ingress) unless this is a node agent"
                    % (name, host_number))

    # KT016, KT048
    def _check_probes(self, container, name):
        liveness = container.child("livenessProbe")
        readiness = container.child("readinessProbe")
        if liveness is None and readiness is None:
            self.add_node(
                container.child("name") or container,
                "KT048",
                "container %r has neither a readiness nor "
                "a liveness probe: the pod is marked "
                "Ready the moment the container starts, "
                "so the Service sends traffic to a "
                "process that is still booting (or already "
                "wedged), and a hung process is never "
                "restarted. Add a readiness probe on a "
                "cheap health endpoint; add liveness only "
                "if a restart actually fixes the failure" % name)
            return
        if readiness is None:
            self.add_node(
                liveness, "KT048",
                "container %r has a liveness probe but "
                "no readiness probe: the pod receives "
                "Service traffic as soon as the container "
                "starts, before the app can serve, so "
                "every rollout drops requests. Add a "
                "readiness probe; liveness alone only "
                "restarts the container", severity="info")
            return
        if liveness is not None and \
                _probe_handler(liveness) is not None and \
                _probe_handler(liveness) == \
                _probe_handler(readiness):
            self.add_node(
                readiness, "KT016",
                "container %r uses the identical probe "
                "for liveness and readiness: the two "
                "answer different questions (should "
                "traffic come here, versus should this "
                "container be killed), so a slow "
                "dependency or a busy moment both drains "
                "the pod and restarts it, turning a "
                "blip into a crash loop. Make liveness "
                "cheap and shallow (process alive) and "
                "readiness the deeper check, or drop "
                "liveness entirely" % name)

    # ------------------------------------------------------
    # Cross-references within the file
    # ------------------------------------------------------
    # KT043, KT044, KT053
    def _check_cross_references(self):
        templates = [pod for pod in self.pod_specs
                     if pod.spec is not None]
        services = [r for r in self.resources
                    if r.kind == "Service"]
        service_names = {r.name for r in services if r.name}
        for service in services:
            spec = service.spec
            if spec is None:
                continue
            type_node = spec.child("type")
            if type_node is not None and \
                    type_node.scalar() == "ExternalName":
                continue
            selector = spec.child("selector")
            if selector is None or not selector.mapping():
                continue
            wanted = {key: node.scalar() for key, node
                      in selector.mapping().items()}
            matched = []
            for pod in templates:
                labels = {key: node.scalar() for key, node
                          in pod.labels.items()}
                if all(labels.get(key) == value
                       for key, value in wanted.items()):
                    matched.append(pod)
            if templates and not matched:
                self.add_node(
                    selector, "KT043",
                    "Service %r selector (%s) matches no "
                    "pod template labels in this file: the "
                    "Service gets zero endpoints, DNS "
                    "resolves, and every connection is "
                    "refused, with nothing in kubectl "
                    "describe pointing at the label typo. "
                    "Align the selector with the template "
                    "labels (or confirm the pods are "
                    "defined in another file)"
                    % (service.name or "",
                       ", ".join("%s=%s" % pair for pair
                                 in sorted(wanted.items()))))
                continue
            if matched:
                self._check_target_ports(service, matched)
        for resource in self.resources:
            if resource.kind != "Ingress":
                continue
            for backend_name, node in \
                    _ingress_backends(resource):
                if backend_name and \
                        backend_name not in service_names and \
                        not _templated(backend_name):
                    self.add_node(
                        node, "KT044",
                        "Ingress %r routes to Service %r, "
                        "which is not defined in this file: "
                        "if it does not exist in the "
                        "namespace either, the ingress "
                        "controller serves 503 for this host "
                        "and the only clue is in controller "
                        "logs. Check the name for a typo, or "
                        "confirm the Service is managed "
                        "elsewhere" % (resource.name or "",
                                       backend_name),
                        severity="info")

    # KT053
    def _check_target_ports(self, service, matched):
        spec = service.spec
        ports = spec.child("ports") if spec else None
        if ports is None:
            return
        named = set()
        for pod in matched:
            for _kind, container in pod.containers():
                cports = container.child("ports")
                if cports is None:
                    continue
                for port in cports.items():
                    pname = port.child("name")
                    if pname is not None and pname.scalar():
                        named.add(pname.scalar())
        for port in ports.items():
            target = port.child("targetPort")
            if target is None or not target.scalar():
                continue
            text = target.scalar().strip()
            if text.isdigit() or _templated(text):
                continue
            if text not in named:
                self.add_node(
                    target, "KT053",
                    "Service %r targetPort %r is a port "
                    "name, but no container in the pods it "
                    "selects declares a port with that "
                    "name: those pods are dropped from the "
                    "endpoints, so the Service routes to "
                    "nothing (or only to the pods that do "
                    "match). Name the containerPort %r, or "
                    "use the numeric port"
                    % (service.name or "", text, text))


def _ingress_backends(resource):
    """(service name, node) for every Ingress backend."""
    out = []
    spec = resource.spec
    if spec is None:
        return out

    def from_backend(backend):
        if backend is None:
            return
        service = backend.child("service")
        if service is not None:
            name = service.child("name")
            if name is not None:
                out.append((name.scalar(), name))
            return
        legacy = backend.child("serviceName")
        if legacy is not None:
            out.append((legacy.scalar(), legacy))

    from_backend(spec.child("defaultBackend"))
    from_backend(spec.child("backend"))
    rules = spec.child("rules")
    if rules is not None:
        for rule in rules.items():
            paths = rule.child("http", "paths")
            if paths is None:
                continue
            for path in paths.items():
                from_backend(path.child("backend"))
    return out


def scan_text(text, filename="<stdin>"):
    """Scan manifest YAML *text* and return a list of Finding.

    A file with no recognizable Kubernetes resources yields a
    ``KT001`` finding rather than an exception or a silent
    skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.yml/*.yaml files."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith((".yml", ".yaml")):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("kubernetes-traps: no "
                              "*.yml/*.yaml files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "kubernetes-traps: %s: no such file or "
                "directory" % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="kubernetes-traps",
        description="Scan Kubernetes manifests for traps "
                    "that nothing complains about: "
                    "privileged containers, root users, "
                    "host namespaces and hostPath volumes, "
                    ":latest images, missing requests and "
                    "limits, plaintext secrets, wildcard "
                    "RBAC, cluster-admin bindings, ingress "
                    "without TLS, selectors that match "
                    "nothing, deprecated apiVersions, "
                    "duplicate YAML keys, and quantity "
                    "unit traps like cpu \"500\" and memory "
                    "\"512M\". It complements "
                    "kube-linter/Polaris/kubeconform rather "
                    "than replacing them. Exit code: 0 "
                    "clean (info findings don't count), 1 "
                    "warning or error findings, 2 usage "
                    "problems or unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="manifest YAML files to scan; a "
                             "directory is scanned "
                             "recursively for *.yml/*.yaml, "
                             "and - reads standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default="info",
        help="only report findings at this severity or "
             "above (default: info, i.e. everything); "
             "filtered-out findings do not affect the "
             "exit code")
    parser.add_argument("--version", action="version",
                        version="kubernetes-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one manifest file, "
                     "directory, or - for stdin")
    as_json = args.json or args.format == "json"
    min_rank = SEVERITY_RANK[args.min_severity]

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("kubernetes-traps: %s: %s"
                  % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(
            f for f in found
            if SEVERITY_RANK[f.severity] <= min_rank)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("kubernetes-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"],
                 counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
