# kubernetes-traps

A manifest is YAML that also happens to be a security
boundary, a scheduling contract, and a small distributed
system, and the failures live in the seams. Somebody copied
a debug snippet with `privileged: true` into the production
Deployment, and the container quietly got every capability
and access to host devices, which is most of the way to root
on the node. Somebody else set `runAsUser: 0` to make a
volume permission error go away, and it stayed. An image
with no tag means `:latest`, so a pod that restarts on
Tuesday runs different code from its sibling that restarted
on Monday, and a rollback rolls back to whatever `latest`
points at now. A `hostPath` volume mounted for a log
directory also mounts whatever else lives on that node path,
and a `hostNetwork: true` added for a metrics scrape put
the pod on the node's network, outside NetworkPolicy
isolation. A Role with `verbs: ["*"]` was written for
today's API and silently covers tomorrow's too.

The quieter versions are everywhere once you look. A
ConfigMap mounted with `subPath` never receives updates, so
the config change that "deployed fine" changed nothing until
somebody restarted the pods by hand. `memory: "512M"` is 512
million bytes, not 512 mebibytes, and `cpu: "500"` is five
hundred whole cores, not five hundred millicores, so the
pod sits Pending waiting for a node that does not exist. A
memory request larger than its limit, a selector that does
not match the template labels, a `batch/v1beta1` CronJob on
a current cluster: the API server rejects the object, and in
a multi-document file everything else still applies, so the
failure hides. A Service selector with a label typo gets
zero endpoints; DNS resolves, connections are refused, and
nothing in `kubectl describe` points at the typo. Identical
liveness and readiness probes turn a slow dependency into a
crash loop, because the same check both drains the pod and
kills it. A duplicate `replicas:` key means one of the two
values is silently ignored.

kubernetes-traps reads manifests line by line, tracking
indentation to recover documents, pod templates, containers,
volumes, services and the rest, and flags the shapes that
produce those bugs, explaining in plain English what
Kubernetes actually does with the manifest and what to write
instead: drop the privilege and add back the one capability
you need, pin the image to a tag or digest, set requests
and limits, mount the ConfigMap without `subPath`, write
`512Mi` and `500m`. Point it at files, a directory, or
stdin. Standard-library Python 3.9+, no dependencies, and
in particular no YAML library: the parser is
indentation-based and deliberately narrow, which the
limitations below are honest about.

This complements kube-linter, Polaris and kubeconform; it
does not replace them. kubeconform validates manifests
against the real Kubernetes schemas, and kube-linter and
Polaris do deeper policy checking with proper YAML parsing
and configuration. If you can run those, run them. What
this gives you is a zero-install pass that runs anywhere
Python runs, with no downloads and no configuration, that
puts the security traps and the correctness traps in one
list: the privileged container and the wildcard RBAC rule
next to the duplicate YAML key, the selector that matches
nothing, the invalid cron schedule, the memory request
larger than its limit. Detection is shape-based, so a
manifest formatted very unusually (flow mappings
everywhere, anchors carrying whole pod specs, Helm
templating) can be misread; the common two-space layout,
including kubectl's indentless sequences, is read
accurately. A container with `runAsNonRoot: true`, an image
pinned by digest, requests and limits set, and an Ingress
with a `tls:` section are all left alone, because all of
those are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/kubernetes-traps
kubernetes-traps k8s/deployment.yml
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/kubernetes-traps
cd kubernetes-traps
python3 -m kubernetes_traps k8s/deployment.yml
```

## What it looks like

There's a deliberately trap-laden web app in `examples/`.
Checking it (output trimmed) gives:

```console
$ kubernetes-traps examples/web-app.yml
...
examples/web-app.yml:48:14: warning KT047 cpu-quantity-unit-trap: cpu '500' means 500 whole cores, not millicores: no node has that much CPU to request, so the pod sits Pending (or the limit throttles nothing and means nothing). If you meant millicores write 500m; half a core is 500m or 0.5
...
examples/web-app.yml:61:12: error KT002 privileged-container: container 'web' is privileged: it gets every capability and access to host devices, which is effectively root on the node and a container escape is a formality. Drop privileged and add back only the specific capability or device the workload needs
...
examples/web-app.yml:70:14: warning KT030 subpath-config-mount: volumeMount of ConfigMap volume 'config' uses subPath, so the file is bind-mounted once and never updates: when the ConfigMap changes, kubelet refreshes the volume but this container keeps the old content until the pod restarts, and the deploy looks successful. Mount the whole volume (use items: to pick keys) or restart the pods when the ConfigMap changes
...
examples/web-app.yml:118:4: warning KT043 service-selector-matches-nothing: Service 'api' selector (app=api) matches no pod template labels in this file: the Service gets zero endpoints, DNS resolves, and every connection is refused, with nothing in kubectl describe pointing at the label typo. Align the selector with the template labels (or confirm the pods are defined in another file)
...
kubernetes-traps: 1 file(s), 15 error(s), 48 warning(s), 12 info
```

The example triggers 52 of the 54 rules; the two it does not
(a document that is not a resource at all, and a selector
that does not match its own template) would contradict the
rest of the file.

## Usage

```bash
kubernetes-traps deployment.yml                  # one file
kubernetes-traps deployment.yml service.yml      # several
kubernetes-traps k8s/                            # a directory: *.yml/*.yaml, recursively
kubernetes-traps - < deployment.yml              # stdin
kubernetes-traps --json k8s/                     # machine-readable findings
kubernetes-traps --format json k8s/              # same thing
kubernetes-traps --min-severity warning k8s/     # drop the info findings
kubernetes-traps --min-severity error k8s/       # only the security landmines
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`KT001` and friends) are stable, so a CI baseline can key
on them even if a message is reworded later. Exit codes: 0
if everything is clean (info findings don't count), 1 if
any warning or error trap was found, 2 for usage problems
and unreadable files. `--min-severity` filters findings
before counting, so filtered-out findings do not affect the
exit code either; `--min-severity error` in CI and the full
run locally is a reasonable split. A file with no
recognizable Kubernetes resources is reported as a `KT001`
finding rather than silently skipped. Directory scans skip
`.git`, `__pycache__`, `venv`/`.venv` and friends.
Cross-reference checks (Service selectors, Ingress
backends, targetPort names) only see the file being
scanned, so scanning a whole directory file by file can
report a backend that lives in the next file; that is why
the Ingress backend check is info.

There is also a small library API if you want findings in
your own tooling:

```python
from kubernetes_traps import scan_text, scan_file, RULES

for finding in scan_file("k8s/deployment.yml"):
    print(finding.code, finding.severity, finding.message)
```

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `KT001` | `invalid-manifest-structure` | error | Tabs in indentation, a document with no `apiVersion`/`kind`, or no `metadata.name`: kubectl rejects the object while the rest of the file still applies |
| `KT002` | `privileged-container` | error | `privileged: true`: every capability and host device access, effectively root on the node |
| `KT003` | `run-as-root` | error | `runAsUser: 0` on the container or pod |
| `KT004` | `run-as-non-root-false` | error | `runAsNonRoot: false` explicitly removes the check that would catch a root image |
| `KT005` | `missing-run-as-non-root` | info | No `runAsNonRoot: true` (and no non-root `runAsUser`), so root-or-not depends on the image's `USER` |
| `KT006` | `allow-privilege-escalation` | warning | `allowPrivilegeEscalation: true`: setuid binaries and file capabilities can raise privileges after a compromise |
| `KT007` | `missing-read-only-root-filesystem` | info | No `readOnlyRootFilesystem: true`, so a compromised process can write anywhere in the image |
| `KT008` | `dangerous-capability` | error/warning | `capabilities.add` with `ALL`/`SYS_ADMIN`/`NET_ADMIN` (error) or `NET_RAW`, `SYS_PTRACE`, `DAC_OVERRIDE` and friends (warning) |
| `KT009` | `host-network` | error | `hostNetwork: true`: the pod shares the node's network namespace and leaves NetworkPolicy isolation |
| `KT010` | `host-pid-or-ipc` | error | `hostPID`/`hostIPC: true`: the container can see and interfere with every process on the node |
| `KT011` | `hostpath-volume` | warning/error | `hostPath` volumes; error for sensitive paths (`/`, `/etc`, `/var/run`, `/proc`, ...) |
| `KT012` | `image-latest-or-untagged` | warning | `image: nginx` or `nginx:latest`: the tag moves, so restarts run different code and rollbacks roll to whatever latest is now |
| `KT013` | `missing-resource-requests` | warning | No cpu or memory request: the scheduler packs the pod as if it used nothing, and it is evicted first under pressure |
| `KT014` | `missing-resource-limits` | warning | No cpu or memory limit: a leak or spike can consume the node and get neighbours OOM-killed |
| `KT015` | `request-exceeds-limit` | error | A cpu/memory/ephemeral-storage request larger than its limit: the API server rejects the pod spec |
| `KT016` | `identical-liveness-readiness-probes` | warning | The same probe handler for liveness and readiness: a slow dependency both drains and restarts the pod |
| `KT017` | `zero-termination-grace-period` | warning | `terminationGracePeriodSeconds: 0`: SIGKILL immediately, no draining or flushing |
| `KT018` | `single-replica` | info | Explicit `replicas: 1`: every rollout, drain and eviction is downtime |
| `KT019` | `deployment-downtime-strategy` | warning/error | `strategy: Recreate`, `maxUnavailable: 100%` (or all replicas), or `maxUnavailable` and `maxSurge` both 0 (error: invalid) |
| `KT020` | `nodeport-service` | warning | Service `type: NodePort` opens a high port on every node, bypassing ingress TLS and auth |
| `KT021` | `default-namespace` | warning | Explicit `namespace: default`: everything lands together, nothing can be cleaned up by namespace |
| `KT022` | `missing-namespace` | info | A namespaced kind with no namespace, so it lands wherever the applying context points |
| `KT023` | `plaintext-secret` | warning | Literal password/secret/token values in env, ConfigMap data, or a Secret's `stringData`/`data` (base64 is not encryption) |
| `KT024` | `automount-service-account-token` | warning | `automountServiceAccountToken: true` on a pod or ServiceAccount: every container gets a Kubernetes API token |
| `KT025` | `rbac-wildcard` | error | `*` in RBAC `verbs`, `resources`, `apiGroups` or `nonResourceURLs`, covering future API surface too |
| `KT026` | `cluster-admin-binding` | error | A RoleBinding/ClusterRoleBinding to `cluster-admin`: unrestricted cluster access |
| `KT027` | `ingress-without-tls` | warning | Ingress rules with no `tls:` section: plain HTTP, credentials in clear |
| `KT028` | `nginx-snippet-annotation` | error | `nginx.ingress.kubernetes.io/*-snippet` annotations: raw nginx config injection, a known ingress-nginx escape hatch |
| `KT029` | `emptydir-for-data` | warning | An `emptyDir` volume whose name or mount path looks like data (`/data`, uploads, db): it dies with the pod |
| `KT030` | `subpath-config-mount` | warning | A ConfigMap/Secret volume mounted with `subPath` never receives updates until the pod restarts |
| `KT031` | `seccomp-unconfined` | warning | `seccompProfile.type: Unconfined` on the pod or a container: full host syscall surface |
| `KT032` | `missing-seccomp-profile` | info | No seccomp profile anywhere, so the default depends on cluster configuration |
| `KT033` | `share-process-namespace` | warning | `shareProcessNamespace: true`: containers in the pod can see and signal each other's processes |
| `KT034` | `cronjob-concurrency-allow` | info | CronJob `concurrencyPolicy: Allow`: a slow run overlaps the next one |
| `KT035` | `invalid-cron-schedule` | error | A CronJob schedule that is not five in-range fields: the API server rejects the CronJob |
| `KT036` | `hpa-fixed-replica-count` | warning/error | HPA `minReplicas` equal to `maxReplicas` (warning: it can never scale, but still fights Git over `spec.replicas`), or min above max (error) |
| `KT037` | `networkpolicy-allows-all` | warning | A NetworkPolicy rule with no `from:`/`to:` (ports only), an empty rule, or `ipBlock` `0.0.0.0/0` / `::/0` |
| `KT038` | `privileged-container-port` | info | `containerPort` below 1024: needs root or `CAP_NET_BIND_SERVICE`, fighting `runAsNonRoot` |
| `KT039` | `deprecated-api-version` | warning | Removed apiVersions: `extensions/v1beta1`, `batch/v1beta1` CronJob, `policy/v1beta1` PodDisruptionBudget, `autoscaling/v2beta*`, `rbac.authorization.k8s.io/v1alpha1`, and friends, with the replacement named |
| `KT040` | `duplicate-yaml-key` | warning | The same key twice in one mapping: one value is silently ignored, usually the first |
| `KT041` | `invalid-resource-name` | error | `metadata.name` or `namespace` that is not a DNS label/subdomain (underscores, uppercase): the API server rejects the object |
| `KT042` | `selector-template-mismatch` | error | A workload selector whose `matchLabels` are not a subset of the template labels, or no selector at all on apps/v1 kinds |
| `KT043` | `service-selector-matches-nothing` | warning | A Service selector matching no pod template labels in the same file: zero endpoints, connections refused |
| `KT044` | `ingress-backend-unknown-service` | info | An Ingress backend Service not defined in the same file: 503s if it does not exist in the namespace either |
| `KT045` | `missing-app-label` | info | Pod template labels with neither `app` nor `app.kubernetes.io/name` |
| `KT046` | `memory-quantity-unit-trap` | info/warning/error | Decimal suffixes (`512M` is not `512Mi`, info), the milli suffix (`512m`, warning), no unit (`512` bytes, warning), or an invalid suffix (`512MB`, error) |
| `KT047` | `cpu-quantity-unit-trap` | warning | A plain cpu quantity of 16 or more (`cpu: "500"` is 500 cores, not millicores): the pod sits Pending |
| `KT048` | `missing-health-probes` | warning/info | No probes at all on a long-running container (warning), or liveness without readiness (info: traffic before the app can serve) |
| `KT049` | `host-port` | warning | `hostPort` binds the node itself: one pod per node, reachable on the node address |
| `KT050` | `invalid-restart-policy` | error | `restartPolicy` other than `Always` in a Deployment/StatefulSet/DaemonSet/ReplicaSet template, or `Always` in a Job/CronJob: the API server rejects both |
| `KT051` | `volume-mount-without-volume` | error | A `volumeMount` whose name has no matching entry in the pod's `volumes` |
| `KT052` | `duplicate-env-var` | warning | The same env var defined twice in one container: the last value wins, the first is dead text |
| `KT053` | `service-target-port-mismatch` | warning | A named Service `targetPort` that no selected container declares: those pods drop out of the endpoints |
| `KT054` | `pdb-blocks-voluntary-disruption` | warning | PodDisruptionBudget `minAvailable: 100%` or `maxUnavailable: 0`: node drains and upgrades stall forever |

## What it is not

It is not a manifest validator, a policy engine, or a
substitute for kubeconform, kube-linter or Polaris on a
repository that can support them. It will not tell you
whether your replica count is right for your traffic,
whether a resource request matches real usage, or whether
an image is trustworthy. It finds the places where a
security context, a tag, a selector, a unit or a YAML quirk
quietly does something other than what the file appears to
say, and explains what each one costs.

## Deliberately not flagged

Some shapes look like traps and are not, and flagging them
would train people to ignore the tool:

- Images pinned by digest or explicit tag, containers with
  `runAsNonRoot: true` and `readOnlyRootFilesystem: true`,
  and capabilities dropped with `drop: ["ALL"]`. That is
  the safe shape; only the dangerous additions are flagged.
- A missing `replicas:` field. The default is 1, but an HPA
  or GitOps tool often owns the count, and setting it in
  the manifest would fight them; only an explicit
  `replicas: 1` is reported, as info.
- `type: LoadBalancer` Services, `concurrencyPolicy`
  left unset (the default is Allow, but writing it is the
  deliberate-looking choice worth a second look), and
  readiness-only probing, where skipping liveness is often
  the right call.
- Service selectors in a file with no pod templates, and
  headless or `ExternalName` services. The pods may be
  defined in another file; `KT043` only fires when the
  file has templates and none of them match.
- Env vars that name a file or a reference rather than a
  value (`DB_PASSWORD_FILE`, `secretKeyRef`), and values
  that are obviously templated (`{{ ... }}`, `${...}`).
- `emptyDir` for caches and scratch space, `subPath` on
  PVC volumes (where it is the normal way to share a
  claim), and a NetworkPolicy with no ingress/egress rules
  at all, which is deny-all and usually deliberate.
- Unknown custom resource kinds with no namespace. They
  may be cluster-scoped, and this tool cannot know;
  `KT022` only covers kinds known to be namespaced.

## Limitations

Honest ones, so you know where the edges are:

- There is no YAML parser. The scanner tracks indentation
  line by line and recovers the structure of conventionally
  formatted manifests: two-space indentation, block
  mappings, lists (including kubectl's indentless style),
  one-line flow mappings and sequences, block scalars
  skipped as data. Deeply nested flow, YAML anchors and
  aliases carrying whole pod specs, merge keys, and
  multi-line plain scalars can be misread or missed. Helm
  templates and kustomize patches are not manifests and
  will draw findings (`KT001` and friends); render first
  (`helm template`, `kustomize build`) and scan the output.
- Detection is shape-based only. It does not evaluate
  expressions, follow references into other files, or know
  what a container does with its privileges. A privileged
  DaemonSet that exists to watch the node is still flagged,
  because the scanner cannot prove the privilege is needed;
  that judgment is yours. Cross-reference checks see one
  file at a time.
- Several checks are deliberately narrow to keep false
  positives down. `KT023` matches credential-shaped names
  with literal values, not entropy, and a Secret manifest
  with literal values is flagged even if your pipeline
  encrypts it later. `KT029` guesses from volume names and
  mount paths. `KT039` knows a fixed list of removed
  apiVersions, not every version every cluster still
  serves. `KT046`/`KT047` check `cpu` and `memory` in
  requests and limits, not every quantity in the file.
- Info findings (`KT005`, `KT007`, `KT018`, `KT022`,
  `KT032`, `KT034`, `KT038`, `KT044`, `KT045`, and the
  decimal-suffix half of `KT046`) are heuristics about
  surprise and operability, not bugs: a single replica and
  a missing namespace are sometimes deliberate. They do
  not affect the exit code.
- Only `*.yml` and `*.yaml` files are picked up when
  scanning a directory. `List` documents are unwrapped;
  other wrapper shapes are not.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable `KT` code (take the
next free number; codes are never reused), and a message
that explains the actual behavior, what Kubernetes, the
kubelet, or the next reader does with this manifest, plus
the fix. Rules that would fire on digest-pinned images,
`secretKeyRef` env vars, or deliberate deny-all
NetworkPolicies will be asked to narrow themselves by shape
first; keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
# or, if you have pytest:
python3 -m pytest tests/
```

The test suite has 199 tests: at least one positive and one
negative case per rule, plus CLI tests for JSON output,
stdin, `--min-severity`, exit codes and directory scans.

MIT licensed.
