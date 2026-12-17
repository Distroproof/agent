# Distroproof agent

The agent runs [Distroproof](https://distroproof.com) package tests. It
claims a test from the Distroproof panel, starts a fresh, locked-down
container of the requested Linux system (on a Docker host, or as a pod on
your Kubernetes cluster), runs the steps the panel sends, and reports what
happened: exit codes, output, timings, and facts about the
programs involved (ELF headers, `#!` lines). The panel turns those facts
into the report users read.

The agent has no opinion about packages or distributions. It does not know
how to install a `.deb`, which mirror a release needs, or why a program
fails to start. It runs what the server says and reports what happened.

```
                 HTTPS (agent token)                                  docker CLI
  panel  <──────────────────────────────>  distroproof-agent  ──────────────────>  dockerd (userns-remap, gVisor)
  /api/runner/v2                                │                                       │
   ping, claim (+ plan), package,               │                                ┌──────┴───────┐
   result (facts)                               │                                │ dp-t<id>-xxx │  one container per test,
                                                │                                │ ubuntu:24.04 │  on bridge dp0
                                                │                                └──────────────┘
                                                │                     DOCKER-USER -> DISTROPROOF-EGRESS
                                                │                     (no private/metadata/host/SMTP)
  /var/lib/distroproof-agent/inflight  <────────┘  journal of held tests (crash recovery)
  127.0.0.1:9187  /healthz /metrics                telemetry
```

## How a test runs

1. **Claim.** While a slot is free (`concurrency`) and the machine has
   enough free disk and memory, the agent asks the panel for work with its
   version and the plan schema it speaks. The panel answers `204`
   (nothing to do), `426` (this agent is too old, with a message) or a
   claim: the target, the package (size, SHA-256, download URL) and the
   **plan**.
2. **Checks.** The claim must validate: the download URL must be on the
   panel's API (so the token never goes elsewhere), the image must be the
   one configured for that system (the panel cannot make the agent run
   other images), and the plan must be well formed (safe file name,
   environment names, schema).
3. **Journal.** The test id is written to disk before any work and removed
   only after the panel accepted the result. Tests left over after a crash
   are reported at the next start.
4. **Download**, streamed to disk with the size limit enforced and the
   SHA-256 checked.
5. **Stage.** The package goes into an empty directory that becomes `/dp`
   in the container. If the plan says so, an archive (tar in any
   compression, or zip) is **checked and rewritten on the host** first:
   format from magic bytes, no absolute paths, no `..`, nothing written
   through a symlink, hard links only to earlier files, no device files,
   no encrypted zip members, limits on unpacked size and entry count; what
   passes becomes one plain tar. Only pure-Rust decoders read untrusted
   input. A refused archive is reported and no container starts.
6. **Container.** `docker create` with the limits below, `docker cp` of
   `/dp` (no host mounts), `docker start`.
7. **Steps.** Each step of the plan is a POSIX shell script with
   arguments, environment, a working directory and a time limit, run as
   root through `docker exec` with stdin closed and output captured (head
   and tail kept). A step says what happens on a timeout or a non-zero
   exit (stop, continue, or collect file facts and stop) and which marker
   lines to capture into variables that later steps receive as
   environment. Values never get pasted into script text. All steps share
   the claim's time limit.
8. **Runtime guard.** While guarded steps run, the agent checks the
   container's disk use and looks for connections to crypto-mining pool
   ports (which the firewall drops): in the container's `/proc/net/tcp` and
   in the firewall's kernel log lines for the container's address (read
   with `journalctl -k`). Either stops the container.
9. **File facts.** When the plan asks for it after a failure, the agent
   runs the plan's candidate script, copies those files out (`docker cp`),
   reads ELF headers (machine, loader, newest glibc / libstdc++ symbol
   versions) or `#!` lines, and checks whether the loader or interpreter
   exists in the container.
10. **CPU check.** After the steps, two CPU readings a few seconds apart;
    if both are high, the process list is reported.
11. **Report.** The facts go to the panel as JSON (schema in
    `protocol/`), retried with backoff; the panel answers with the verdict
    it made. The container is removed.

The wire types are in [`protocol/`](protocol/src/lib.rs): `Plan` (what the
panel sends) and `Facts` (what the agent reports).

## Security model

The agent runs untrusted code, so the host must be a machine dedicated to
testing. What is in place:

- **Kernel isolation (gVisor)** with `runtime = "runsc"`: every test
  system runs in a [gVisor](https://gvisor.dev) sandbox. Its system calls
  are served by gVisor's user-space kernel (the Sentry), which itself runs
  under a tight seccomp filter as an unprivileged, user-namespaced host
  process; the test never talks to the host kernel directly. Without it
  (runc) containers share the host's kernel and a kernel bug is a way out.
- **userns-remap** (`deploy/docker-daemon.json`): root in a container is an
  unprivileged uid on the host. Default seccomp and AppArmor profiles,
  `no-new-privileges`, no `--privileged`, no host mounts, no Docker socket,
  no host PID/IPC/network namespaces.
- **Capabilities**: Docker's default set minus `NET_RAW`, `MKNOD` and
  `AUDIT_WRITE` (package managers need the others; inside the user
  namespace they do not apply to the host).
- **Limits** per container (config `[limits]`): memory and swap, CPUs,
  pids, open files, a tmpfs `/tmp`, the claim's time limit, and a disk-use
  limit enforced by the runtime guard.
- **Network**: an own bridge (`dp0`, no inter-container traffic) and
  `deploy/distroproof-firewall`, applied by a systemd unit whenever Docker
  starts: drops private, CGNAT, loopback, link-local (cloud metadata) and
  reserved ranges and the host's own addresses; rejects outbound SMTP;
  drops mining-pool ports; rate-limits new connections per container;
  drops traffic to the host and IPv6. `distroproof-agent doctor` probes it
  from a real container. Public egress stays open on purpose: install
  scripts download from anywhere.
- **The agent process**: its own user, in groups `docker` (root-equivalent;
  the one large privilege) and `systemd-journal` (to read the firewall's
  mining-port log lines), under systemd sandboxing (`ProtectSystem=strict`,
  `NoNewPrivileges`, no capabilities, syscall filter; see
  `deploy/distroproof-agent.service`). The token file must be mode 600 and
  owned by the service user or root, or the agent refuses to start. The
  token is never logged.
- **Trust in the panel**: the agent runs the scripts the panel sends, inside
  the container only. The panel cannot choose images outside the config,
  cannot make the agent write outside its work directory (file names are
  checked) and cannot send the token to another host.
- **Supply chain**: `Cargo.lock` committed, `--locked` builds, rustls only.

Report security problems as described in [SECURITY.md](SECURITY.md).

### Kernel isolation (gVisor)

Install runsc as gVisor's install guide describes
(https://gvisor.dev/docs/user_guide/install/, the apt repository on
Debian/Ubuntu), register it with Docker (`deploy/docker-daemon.json` has the
`runtimes` entry; `sudo systemctl reload docker` picks it up without a
restart) and set `runtime = "runsc"` in the config. Notes:

- runsc must run with `--overlay2=none`. Its default keeps the container's
  writable layer inside the sandbox, where `docker cp` (file facts) and
  `docker inspect --size` (disk guard) cannot see it; `doctor` fails
  without the flag.
- Run it with `--systrap-disable-syscall-patching=true` too: gVisor's
  systrap platform rewrites `syscall` instructions in running programs for
  speed, and on some systems that corrupts code (Mageia 9: every
  `bash -c` dies with SIGSEGV/SIGILL). Without patching we measured no
  slowdown in a syscall-heavy benchmark; `doctor` warns when it is missing.
- It works with userns-remap: the sandbox processes run as the remapped
  host uid. Docker's default seccomp profile is still enforced, by gVisor
  inside the sandbox; AppArmor profiles are not used (gVisor confines
  itself with its own seccomp filter).
- No `/dev/kvm` is needed: runsc's default platform (systrap) works in
  ordinary VMs. System calls cost more than under runc, so package
  installs run somewhat slower.
- gVisor's network stack cannot reach Docker's embedded DNS server
  (127.0.0.11 lives on the host side of the container's network
  namespace), so under runsc the agent writes the host's upstream name
  servers (or config `dns`) into each test system's `/etc/resolv.conf`
  after start. They must be public addresses: the firewall drops the rest.
- gVisor's `/proc/net/tcp` shows no remote address while a connection is
  still being set up, so the mining-port check also reads the firewall's
  kernel log; `docker top` cannot see processes inside gVisor, so the
  process list of the CPU check is taken inside the system.
- gVisor implements most, not all, of Linux (no kernel modules, some
  `ioctl`s and `/proc` files differ, setuid bits do not raise privileges).
  Tests run as root in a container without `/dev/fuse` under either
  runtime, so AppImages extract themselves as before.

## Requirements

- Linux x86_64 (Ubuntu 24.04 is what we run), a dedicated machine or VM.
- Docker CE with `deploy/docker-daemon.json` as `/etc/docker/daemon.json`
  (userns-remap, no-new-privileges, a Docker Hub pull mirror, the gVisor
  runtime).
- gVisor's `runsc` (see "Kernel isolation (gVisor)").
- `iptables` (for the firewall unit) and systemd.
- Rust (stable) to build.
- An agent token from the Distroproof panel.

## Build

```sh
cargo build --release --locked -p distroproof-agent
./target/release/distroproof-agent version
```

## Install and run

`deploy/distroproof-agent-deploy` installs a pinned commit of this
repository: it builds it, installs the binary into
`/opt/distroproof-agent/releases/<sha>` with a verified `SHA256SUMS`,
installs the systemd units, the firewall and the service user, writes a
default config if there is none, runs `doctor`, switches
`/opt/distroproof-agent/current` atomically (keeping the previous release)
and restarts the service.

```sh
sudo deploy/distroproof-agent-deploy            # first time, from a checkout
sudoedit /etc/distroproof-agent/config.toml     # api_url, name, [distros]
sudo install -m 600 -o distroproof-agent /dev/stdin /etc/distroproof-agent/token   # paste the token, then Ctrl-D
sudo distroproof-agent doctor
sudo systemctl restart distroproof-agent

sudo distroproof-agent-deploy v0.1.0            # later: a tag or commit
sudo distroproof-agent-rollback                 # back to the previous release
```

Configuration reference with defaults: `deploy/config.example.toml`.
`[distros]` maps the panel's system keys to images; only those images run,
apart from custom images when `[custom_images]` is enabled (below).

### Custom images

A team can register its own image (a golden RHEL or Ubuntu image on GHCR,
ECR Public or Docker Hub) as a test system "based on" one of the known
systems. With `[custom_images] enabled = true` the agent tells the panel
in each claim (`"agent": {"custom_images": true}`) and accepts targets with
a `custom` object; their image must be pinned by digest. Before anything
runs the agent checks:

- the reference: `registry/repository@sha256:<64 hex digits>` (a tag alone
  is refused);
- the registry: a public host name, not an IP address, `localhost`, a
  single-label name, `.local` or `.internal`; in `allowed_registries` when
  that is set, never in `blocked_registries` (`*.example.com` matches
  subdomains);
- on Docker: the registry's manifest, anonymously, through a resolver that
  refuses private addresses: the image must have this host's platform
  (`linux/amd64` or `linux/arm64`) and be at most `max_size_mb` compressed.
  Then it is pulled within the test's time, the pull stops when the disk
  falls below `min_free_disk_gb`, and an image over `max_unpacked_mb`
  unpacked is removed. The image is removed after its test (`maintain`
  removes any left over, and `doctor` lists them).

A refusal is reported as `custom_image_refused`, `custom_image_too_large`
or `custom_image_pull_failed` with the reason; the panel shows it and does
not charge the test. On Docker only public images can be pulled.

**Internal registries (your own runner).** With
`allow_internal_registries = true` the agent also accepts images from your
network: single-label hosts with a port (`registry:5000`), private names
(`.internal`, `.local`, `.lan`, `.corp`, `.home.arpa`, `.svc`, ...) and
private or CGNAT IP addresses (`10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`). It says so in each claim
(`"agent": {"internal_registries": true}`), and the panel sends such
systems only to your team's agents that do. The digest, `allowed_registries`
and `blocked_registries` still apply; loopback, link-local (cloud metadata),
`0.0.0.0`, public IP literals, `localhost` and metadata host names are
always refused. On Docker the image is pulled by the host's daemon without
the registry probe (configure its credentials or `insecure-registries`
there); `max_unpacked_mb` and the disk reserve still apply. The Helm chart
turns this on by default (`customImages.allowInternalRegistries`). Leave it
off on a shared runner.

```sh
# registered in Distroproof as harbor.corp.internal/team/rhel9@sha256:<digest>
helm upgrade --install distroproof-agent oci://ghcr.io/distroproof/charts/distroproof-agent \
  --set customImages.allowInternalRegistries=true   # the default
```

## Operate

```sh
distroproof-agent doctor              # token, panel API, Docker, isolation, runtime, images, firewall, kernel log, egress, custom images, disk, memory
distroproof-agent check-config        # parse the config, no network
journalctl -u distroproof-agent -f -o cat      # JSON lines
curl -s 127.0.0.1:9187/healthz; curl -s 127.0.0.1:9187/metrics
distroproof-agent maintain            # pull configured images, prune (daily timer does this)
distroproof-agent janitor             # remove leftover test containers
distroproof-agent exec --plan plan.json --file pkg.deb --image ubuntu:24.04   # run a plan locally, print the facts
```

On stop the agent claims nothing new, lets running tests finish for
`shutdown_grace_seconds`, then stops them and reports them.

## Run on your Kubernetes cluster

The agent can run Distroproof tests on your own cluster: one `helm install`
starts the agent, and every tested system runs as its own pod in your
cluster.

### Requirements

- Kubernetes 1.27 or newer (any distribution or managed service) and Helm 3.
- Outbound HTTPS from the cluster to `app.distroproof.com` and to the
  registries of the test images (Docker Hub, quay.io, ghcr.io,
  registry.access.redhat.com, registry.suse.com, cgr.dev, depending on the
  systems you keep), and to `ghcr.io` for the agent image. No inbound ports.
- A paid Distroproof plan for the team that owns the runner, and a runner
  token from Settings > Runners.
- Nodes for linux/amd64 or linux/arm64 (the agent image has both; most
  test images do too).
- The test namespace must allow the Pod Security "baseline" level (test
  systems run as root, without privileged mode; "restricted" refuses them).

### Install

```sh
helm install distroproof-agent oci://ghcr.io/distroproof/charts/distroproof-agent \
  --namespace distroproof --create-namespace \
  --set agent.name=my-cluster \
  --set agent.token=<TOKEN>
```

Then check that the runner turns "online" in Distroproof Settings >
Runners, and run the built-in checks (API access, RBAC, a real test pod,
the egress filter):

```sh
kubectl -n distroproof logs deploy/distroproof-agent -f
kubectl -n distroproof exec deploy/distroproof-agent -- \
  distroproof-agent --config /etc/distroproof-agent/config.toml doctor
```

To keep the token out of Helm's release data, put it in a Secret (key
`token`) and pass its name:

```sh
kubectl create namespace distroproof
kubectl -n distroproof create secret generic distroproof-agent --from-literal=token=<TOKEN>
helm install distroproof-agent oci://ghcr.io/distroproof/charts/distroproof-agent \
  --namespace distroproof --set agent.name=my-cluster --set agent.existingSecret=distroproof-agent
```

Upgrade (running tests may finish for `shutdownGraceSeconds`, then the
new agent starts) and uninstall:

```sh
helm upgrade distroproof-agent oci://ghcr.io/distroproof/charts/distroproof-agent -n distroproof --reuse-values
helm uninstall distroproof-agent -n distroproof
```

Every value is described in
[charts/distroproof-agent/README.md](charts/distroproof-agent/README.md).

### How it works on Kubernetes

The agent runs as a Deployment (one replica, `Recreate`) with its own
ServiceAccount. A namespaced Role in the test namespace lets it create, get,
list and delete pods and use `pods/exec` and `pods/attach`; nothing else,
no cluster-wide rights. At start it checks the API and these rights
(SelfSubjectAccessReview) and removes leftover test pods of its own.

For each test it creates a pod labelled with the target id and the
agent's name (`distroproof.com/target`, `distroproof.com/agent`):

- an init container `stage` (the agent's own image) receives the package
  directory as a tar stream over `pods/attach`, unpacks it into an
  emptyDir mounted at `/dp` and exits. The distro image needs no tools for
  this, and `/dp` is complete before the test system starts.
- the container `test` (the distro image) runs `tail -f /dev/null` as
  root. Each step runs through `pods/exec` with output bounded (head and
  tail kept) and the exit code taken from the exec status. A step that
  runs past its time limit deletes the pod. Files for the facts are read
  with `tail -c +1` inside the system, so the agent never needs access to
  other processes' filesystems. `/tmp` is a memory-backed emptyDir like
  Docker's tmpfs; `shareProcessNamespace` makes the pause container PID 1,
  which reaps orphaned processes like `docker run --init`.

The kubelet pulls the test images (`tests.imagePullPolicy`, default
`Always`, so a tag gives its current image); the facts record the image
digest the pod ran. The agent never runs images outside its `distros`
list.

### Security model on Kubernetes

What is in place by default:

- Test pods: not privileged; no host network, PID, IPC or host paths; no
  service account token (`automountServiceAccountToken: false`), no
  service environment variables; seccomp `RuntimeDefault`; no privilege
  escalation; capabilities: Docker's default set minus `NET_RAW`, `MKNOD`
  and `AUDIT_WRITE` (package managers need the rest); cpu, memory and
  ephemeral-storage limits (`tests.resources`, enforced by the kubelet;
  the chart's default requests are small, so a test pod fits on a 2-vCPU
  node);
  `activeDeadlineSeconds` as a backstop. The pod meets Pod Security
  "baseline".
- A NetworkPolicy (`networkPolicy.enabled`, default on): no ingress to
  test pods; egress only to the cluster DNS and to public IPv4 addresses,
  not to private, CGNAT, loopback, link-local (cloud metadata
  `169.254.169.254`) or reserved ranges (`networkPolicy.blockedCidrs`), and
  not to SMTP or known mining-pool ports (`networkPolicy.blockedPorts`).
  **A NetworkPolicy does nothing unless your CNI enforces it** (Calico,
  Cilium, most managed CNIs with policy enabled); the doctor probes it from
  a real test pod. If your pods use public IP ranges, add them to
  `blockedCidrs`.
- The agent pod: non-root (65532), read-only root filesystem, no
  capabilities, seccomp `RuntimeDefault`; distroless image with a static
  binary, no shell. The token comes from a Secret through an environment
  variable and is never logged.

What you should add for untrusted packages:

- **gVisor** (`tests.runtimeClassName`): without a sandboxed runtime, test
  code talks to the node's kernel, and a kernel bug is a way out of the
  container. Install gVisor on the nodes (https://gvisor.dev/docs/user_guide/containerd/quick_start/),
  create a RuntimeClass (handler `runsc`) and set
  `--set tests.runtimeClassName=gvisor`. GKE Sandbox provides the
  RuntimeClass `gvisor` ready-made.
- **A dedicated node pool** for test pods (`tests.nodeSelector`,
  `tests.tolerations`), so they never share a node with production.
- **User namespaces** (`tests.userNamespace=true`, Kubernetes 1.33+ with
  node support): root in a test is an unprivileged uid on the node.

Limits that differ from the Docker host: Kubernetes has no per-pod pids or
open-file limit in the pod spec (set the kubelet's `podPidsLimit`), the
disk guard is the kubelet's ephemeral-storage eviction instead of the
agent's own check, the mining-port guard sees only connections in the test
system's `/proc/net/tcp` (there is no firewall log), and the background CPU
check reads the test container's cgroup when it is visible.

### What data leaves the cluster

The same as for any Distroproof test: the agent downloads the package
from Distroproof (it was uploaded there), and sends back the facts of each
test: exit codes, the steps' output (head and tail), timings, the image
digest, and ELF/`#!` facts of files the plan asks about. Distroproof keeps
those for the report. Nothing else is sent: no cluster credentials, no
other workloads' data. Distroproof never connects into the cluster; the
agent opens every connection. Tests themselves reach the internet (package
mirrors, install scripts) like on any machine.

### Private registries, mirrors and air-gapped clusters

- Test images from a private registry or a pull-through mirror: set
  `distros` to the mirrored image names (the system keys must stay the
  panel's) and `tests.imagePullSecrets` to the pull secret names. The
  agent image itself: `image.repository` and `imagePullSecrets`.
- Air-gapped clusters: the agent still needs outbound HTTPS to
  `app.distroproof.com` (that is how it gets work and reports results).
  Images can come from an internal registry; with pre-pulled images set
  `tests.imagePullPolicy=IfNotPresent` (or `Never`). Most package tests
  download from distro mirrors; without internet access those steps fail.
- A package mirror inside your network: allow it with
  `networkPolicy.extraEgress`.
- Custom images (your own images registered in Distroproof, pinned by
  digest) are pulled by the cluster with `tests.imagePullSecrets`, so they
  can be private (ECR, GHCR). `customImages.enabled` (default `true`)
  turns them on; `customImages.allowedRegistries` limits where they may
  come from. Internal registries (`registry:5000`, `harbor.corp.internal`,
  `.svc`, private IP addresses) are accepted by default
  (`customImages.allowInternalRegistries`); loopback, link-local (cloud
  metadata) and `localhost` are always refused.

### Troubleshooting

```sh
kubectl -n distroproof logs deploy/distroproof-agent            # JSON lines; "claim failed" says why
kubectl -n distroproof exec deploy/distroproof-agent -- distroproof-agent --config /etc/distroproof-agent/config.toml doctor
kubectl -n distroproof get pods -l distroproof.com/role=test     # running test pods
kubectl -n distroproof describe pod <dp-t...>                   # scheduling / image pull problems
kubectl -n distroproof get events --sort-by=.lastTimestamp
kubectl auth can-i create pods/exec -n distroproof --as=system:serviceaccount:distroproof:distroproof-agent
```

- `the panel refused the runner token (401)`: the token is wrong or was
  replaced in Settings > Runners.
- `kubernetes RBAC: ... may not ...`: `rbac.create=false` without an
  equivalent Role, or `tests.namespace` points to another namespace than
  the Role.
- Test pods `Pending` with `Insufficient cpu/memory`: lower
  `tests.resources.requests` or `agent.concurrency`, or add nodes. The
  test fails with the scheduler's message (`0/1 nodes are available: 1
  Insufficient cpu`) once the pod has been unschedulable for
  `tests.scheduleTimeout` seconds (default 30; raise it when a cluster
  autoscaler adds nodes on demand), and the doctor reports it at once.
- `ErrImagePull`: the node cannot pull the test image (registry access,
  rate limits, `tests.imagePullSecrets`).
- Pods refused with `violates PodSecurity "restricted"`: label the test
  namespace `pod-security.kubernetes.io/enforce=baseline`.
- Egress filter warnings in the doctor: the CNI does not enforce
  NetworkPolicy, or `networkPolicy.enabled=false`.

## Run on a throwaway VM (oneshot)

`distroproof-agent oneshot` tests one target on the machine it runs on and
exits: the VM itself is the clean system. The panel uses it to test on
virtual machines it starts in a customer's cloud account (AWS: official
AMIs of Ubuntu, Debian, Amazon Linux, Fedora, AlmaLinux, Rocky, CentOS
Stream, SLES; x86_64 and aarch64). The VM's user-data downloads a static
binary, runs it once and the instance terminates when it powers off.

```sh
curl -fsSLO https://distroproof.com/dl/agent/0.4.0/distroproof-agent-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://distroproof.com/dl/agent/0.4.0/SHA256SUMS
grep x86_64 SHA256SUMS | sha256sum -c -
tar -xzf distroproof-agent-x86_64-unknown-linux-musl.tar.gz distroproof-agent
sudo ./distroproof-agent oneshot --api-url https://app.distroproof.com/api/runner/v2 \
    --token-file /run/distroproof/token --shutdown
```

- Static (musl) binaries for `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl` are on each GitHub release with
  `SHA256SUMS`, and mirrored to `https://distroproof.com/dl/agent/<version>/`
  (`latest.txt` names the newest). They run on glibc and musl systems and
  need nothing from the system but `/bin/sh`.
- No config file. The token file is read and deleted at once. The agent
  claims with `backend: "vm"`, `capacity: 1` and no `distros`: the panel
  binds the token to one target and answers 204 until it is ready, for up
  to `--max-wait` seconds (default 300).
- The vm backend runs each step directly on the machine as root through
  `/bin/sh`, in its own process group (a timeout kills the group) and, on
  cgroup v2, in the cgroup `/sys/fs/cgroup/distroproof-<target>` (CPU use
  of everything the test started; it is all stopped at the end). `/dp` is a
  fresh 0755 directory (relabelled with `restorecon` under SELinux). File
  reads follow the same rules as the other backends (regular files only,
  no symlink as the last component, size limit). The reported limits are
  the machine's CPUs, memory and root filesystem size.
- The result is posted with retries. Exit code 0 when the panel has it,
  1 otherwise, 2 for a bad token file.
- `--shutdown` powers the machine off at the end, also after errors and
  panics (`poweroff`, then `shutdown -h now`, `systemctl poweroff`,
  `halt -p`, then forced). A watchdog does the same if the agent hangs.
  Without the flag nothing is powered off, so it is safe on a dev machine.
- Logs go to stdout and to `/dev/console` (the serial console, so the
  cloud's console output shows them).
- Start it detached from cloud-init (for example with `systemd-run`) when
  you can: the plan's first step waits for cloud-init and package-manager
  locks to settle, and it cannot wait for a cloud-init that is waiting for
  the agent.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`tests/worker_integration.rs` runs the whole service against a mock panel
and a scripted fake backend: claim, download, steps, facts, idle polling,
409, 422, 426, retries, checksum mismatch, graceful and forced shutdown,
crash recovery, panic isolation, wrong image.

`tests/kubernetes_backend.rs` runs the kubernetes backend against a real
cluster (kind is enough; ignored by default, see the file for the
commands): debian, alpine and fedora pods, /dp, exec, env and workdir,
exit codes, bounded output, file reads, timeouts, janitor, image pull
failures.

```sh
helm lint charts/distroproof-agent --set agent.name=x --set agent.token=x
docker build -t ghcr.io/distroproof/agent:dev .
```

`tests/oneshot_integration.rs` runs `oneshot` against a mock panel, with
real shell steps on the vm backend: waiting for the target, claim body,
facts, retries, 426, no target in time.

Releases: pushing a tag `vX.Y.Z` (equal to the crate's and the chart's
version) publishes the multi-arch image `ghcr.io/distroproof/agent:X.Y.Z`
(and `:latest`), the chart `oci://ghcr.io/distroproof/charts/distroproof-agent`
and the static binaries with `SHA256SUMS` on the GitHub release.
`scripts/publish-site.sh X.Y.Z` mirrors the release's binaries to
`https://distroproof.com/dl/agent/X.Y.Z/` (server helper:
`scripts/server/distroproof-agent-publish`).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
