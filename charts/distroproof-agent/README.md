# distroproof-agent Helm chart

Runs the [Distroproof](https://distroproof.com) agent on your Kubernetes
cluster: the agent claims tests for your team's runner and runs every
tested Linux system as its own locked-down pod in your cluster. Source,
security model and troubleshooting:
[github.com/Distroproof/agent](https://github.com/Distroproof/agent#run-on-your-kubernetes-cluster).

```sh
helm install distroproof-agent oci://ghcr.io/distroproof/charts/distroproof-agent \
  --namespace distroproof --create-namespace \
  --set agent.name=my-cluster \
  --set agent.token=<TOKEN>
```

Requirements: Kubernetes 1.27+, Helm 3, outbound HTTPS to
`app.distroproof.com` and the image registries, a paid Distroproof plan and
a runner token (Settings > Runners). The test namespace must allow Pod
Security "baseline".

What it creates: a Deployment (1 replica, `Recreate`) with the agent, a
ServiceAccount, a Role and RoleBinding in the test namespace (pods: create,
get, list, delete; pods/exec and pods/attach: create, get), a Secret with
the token (unless `agent.existingSecret`), a ConfigMap with the agent's
`config.toml`, and a NetworkPolicy for the test pods.

## Values

| Value | Default | Meaning |
|---|---|---|
| `agent.name` | `""` | Name of this runner in logs and facts. **Required.** |
| `agent.token` | `""` | Runner token from Settings > Runners; stored in a Secret this chart creates. |
| `agent.existingSecret` | `""` | Existing Secret with the token under the key `token`; used instead of `agent.token`. |
| `agent.apiUrl` | `https://app.distroproof.com/api/runner/v2` | The Distroproof runner API. |
| `agent.concurrency` | `2` | Tests (test pods) at the same time, 1-32. |
| `agent.logLevel` | `info` | `trace`, `debug`, `info`, `warn`, `error` (or a `RUST_LOG` filter). |
| `agent.logFormat` | `json` | `json` or `text`. |
| `image.repository` | `ghcr.io/distroproof/agent` | Agent image (also the test pods' `stage` init container). |
| `image.tag` | chart `appVersion` | Agent image tag. |
| `image.pullPolicy` | `IfNotPresent` | Pull policy of the agent image. |
| `imagePullSecrets` | `[]` | Pull secrets of the agent pod (`[{name: ...}]`). |
| `tests.namespace` | release namespace | Namespace of the test pods. Must exist; the Role and NetworkPolicy are created there. |
| `tests.runtimeClassName` | `""` | RuntimeClass of the test pods, e.g. `gvisor` (recommended). Empty: cluster default. |
| `tests.resources.limits` | `cpu: 2`, `memory: 2Gi`, `ephemeral-storage: 10Gi` | Limits of the test container (`cpu`, `memory`, `ephemeral-storage`; `memory` required). |
| `tests.resources.requests` | `cpu: 250m`, `memory: 256Mi`, `ephemeral-storage: 1Gi` | Requests of the test container: small, so a test pod fits on a 2-vCPU node. `{}`: the limits. |
| `tests.scheduleTimeout` | `30` | Seconds a test pod may stay unschedulable before the test fails with the scheduler's message (e.g. `0/1 nodes are available: 1 Insufficient cpu`). Raise it (e.g. `600`) when a cluster autoscaler adds nodes on demand. |
| `tests.tmpSize` | `1Gi` | Size of the memory-backed `/tmp` in test pods (counts towards memory). |
| `tests.nodeSelector` | `{}` | Node labels for test pods (a dedicated pool, `kubernetes.io/arch`). |
| `tests.tolerations` | `[]` | Tolerations of test pods. |
| `tests.imagePullSecrets` | `[]` | Secret names for pulling test images and the stage image. |
| `tests.imagePullPolicy` | `Always` | `Always` (current image of each tag), `IfNotPresent` or `Never` (air-gapped, pre-pulled). |
| `tests.userNamespace` | `false` | `hostUsers: false` for test pods (Kubernetes 1.33+, node support needed). |
| `tests.dnsServers` | `[]` | Public IPv4 name servers for test pods (`dnsPolicy: None`). Empty: cluster DNS. |
| `tests.podLabels` | `{}` | Extra labels on test pods. |
| `tests.podAnnotations` | `{}` | Extra annotations on test pods. |
| `customImages.enabled` | `true` | Accept custom images (your own images registered in Distroproof, pinned by digest). The cluster pulls them with `tests.imagePullSecrets`. |
| `customImages.allowInternalRegistries` | `true` | Also accept internal registries (`registry:5000`, `harbor.corp.internal`, `.local`, `.svc`, private IP addresses): your cluster pulls them inside your network. Loopback, link-local (cloud metadata) and `localhost` are always refused. |
| `customImages.allowedRegistries` | `[]` | Registry hosts custom images may come from (`host`, `host:port`, `*.domain`). Empty: any registry with a public host name. |
| `customImages.blockedRegistries` | `[]` | Registry hosts refused for custom images. |
| `networkPolicy.enabled` | `true` | NetworkPolicy for test pods: no ingress, egress only to DNS and public addresses. Needs a CNI that enforces NetworkPolicy. |
| `networkPolicy.blockedCidrs` | private, CGNAT, loopback, link-local, reserved IPv4 ranges | IPv4 ranges test pods may not reach (includes `169.254.169.254`). |
| `networkPolicy.blockedPorts` | SMTP (25, 465, 587) and mining-pool ports | TCP/UDP ports test pods may not use; `[]` allows every port. |
| `networkPolicy.allowIPv6` | `false` | Allow egress to global unicast IPv6 (`2000::/3`). |
| `networkPolicy.dns.namespaceSelector` | `kubernetes.io/metadata.name: kube-system` | Where the cluster DNS runs. |
| `networkPolicy.dns.podSelector` | `k8s-app: kube-dns` | The cluster DNS pods. |
| `networkPolicy.extraEgress` | `[]` | Extra NetworkPolicy egress rules for test pods (e.g. an internal mirror). |
| `serviceAccount.create` | `true` | Create the agent's ServiceAccount. |
| `serviceAccount.name` | release full name | ServiceAccount name. |
| `serviceAccount.annotations` | `{}` | ServiceAccount annotations. |
| `rbac.create` | `true` | Create the Role and RoleBinding. |
| `resources` | requests `cpu: 100m`, `memory: 128Mi`; limits `memory: 512Mi` | Resources of the agent pod. |
| `workDir.sizeLimit` | `20Gi` | emptyDir for downloaded packages. |
| `podSecurityContext` | non-root 65532, seccomp `RuntimeDefault` | Agent pod security context. |
| `securityContext` | no privilege escalation, read-only root, drop `ALL` | Agent container security context. |
| `podAnnotations` | `{}` | Agent pod annotations. |
| `podLabels` | `{}` | Agent pod labels. |
| `nodeSelector` | `{}` | Agent pod node selector. |
| `tolerations` | `[]` | Agent pod tolerations. |
| `affinity` | `{}` | Agent pod affinity. |
| `priorityClassName` | `""` | Agent pod priority class. |
| `metrics.port` | `9187` | `/healthz` (probes) and `/metrics` (Prometheus) of the agent. |
| `shutdownGraceSeconds` | `60` | On stop, running tests may finish this long. |
| `distros` | every system Distroproof offers | Distroproof system key -> image. Remove systems you do not want; mirror images by changing the image (keep the key). |

## Checks

```sh
kubectl -n distroproof logs deploy/distroproof-agent -f
kubectl -n distroproof exec deploy/distroproof-agent -- \
  distroproof-agent --config /etc/distroproof-agent/config.toml doctor
```

The doctor checks the token and the panel API, the Kubernetes API and
RBAC, starts a real test pod (staging, exec, file read) and probes egress
from it (metadata, private ranges, the cluster API and SMTP must be
blocked, public HTTPS open).

## License

Apache-2.0.
