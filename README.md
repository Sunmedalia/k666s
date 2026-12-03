<p align="center">
  <img src="assets/banner.svg" alt="k666s — All-in-One Kubernetes Terminal Command Center" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0-38BDF8?style=flat-square&logo=github" alt="Release v0.1.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/client--go-v0.31.4-326CE5?style=flat-square&logo=kubernetes&logoColor=white" alt="Kubernetes client-go v0.31.4" />
  <img src="https://img.shields.io/badge/kubectl-Zero%20Dependency-34D399?style=flat-square" alt="Zero kubectl Dependency" />
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-818CF8?style=flat-square" alt="macOS | Linux | Windows" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <strong>One single-binary Kubernetes terminal command center for real-time cluster operations, 5-pillar diagnostics, multi-hop RBAC attack path analysis, and incident response forensics.</strong>
</p>

<p align="center">
  <a href="#why-k666s">Why k666s?</a> •
  <a href="#core-pillars">Core Pillars</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#installation">Installation</a> •
  <a href="#cli-suite">CLI Suite</a> •
  <a href="#tui-shortcuts">TUI Shortcuts</a> •
  <a href="#configuration--skins">Configuration</a>
</p>

---

## Why k666s?

Operating and securing Kubernetes in production usually means juggling five disconnected tools—a terminal dashboard, a log aggregator, a cluster linter, an RBAC graph database, and an incident response toolkit. **k666s** unifies all of them into **one static Go binary** with **zero `kubectl`**, **zero Neo4j / external database**, and **zero in-cluster agents** required to get started.

| Capability | Traditional Fragmented Stack | **k666s** |
| :--- | :--- | :--- |
| **Real-Time TUI & CRD Explorer** | `k9s` + manual `kubectl` commands | Built-in `SharedInformer` Watch TUI + dynamic CRD discovery + `:` fuzzy command palette |
| **Multi-Pod Aggregated Logs** | `stern` + `jq` | Built-in Stern-grade virtualized 20k-line ring buffer, regex `F`/`K`, JSON projection `J`, `--since` |
| **Cluster Health & CI Gates** | `popeye` / ad-hoc scripts | **51 rules** across **5 pillars**, causal root-cause graph, A–F scorecard, 6 formats + anonymized AI `--explain` |
| **RBAC Attack Path Graph** | `krane` / `rbac-tool` + Neo4j | Pure-Go in-memory graph (**16 escalation classes**), Greedy Min-Cut Choke Points, Policy Gen & GitOps What-If Diff |
| **IR, Compliance & Forensics** | `kubescape` + shell triage scripts | **29 YAML+CEL rules** (MITRE / NSA-CISA / CIS 1.8), Chain-of-Custody `SHA256SUMS` bundles, Audit Logs, CNI Quarantine & CO-RE eBPF |
| **Runtime Dependencies** | `kubectl` + Python/Node/DB | **Single static Go binary (`CGO_ENABLED=0`)** — drop onto a bastion and run |

### Key Advantages

- **Zero-Dependency Single Binary**: Built directly on Kubernetes `client-go` (`v0.31.4`), Bubble Tea, Lip Gloss, and Google `cel-go`. No `kubectl` shell-outs, no external graph DB, and instant startup on macOS, Linux, and Windows.
- **Security-First & Fail-Closed**: Enforces strict `--readonly` mode across TUI, plugins, and mutations; never reads or persists `Secret.Data` values during RBAC/diagnostic/forensic collection (metadata-only / TLS-expiry-only); locks critical compliance controls as `NonSuppressible` redlines; deterministically anonymizes cluster details before any opt-in AI prompt (`--explain-dry-run` verifiable).
- **Production-Safe under Restricted RBAC**: Event-driven `SharedInformer` cache with Watch coalescing automatically degrades to namespace-scoped Watch/List on HTTP `403`, never crashing or flooding the API server.
- **Interactive TUI + CI/CD Automation**: Every engine—Diagnostics (`k666s doctor`), RBAC (`k666s rbac`), and Incident Response (`k666s ir`)—powers both an interactive keyboard-driven TUI workspace and headless CLI pipelines with SARIF 2.1.0, JUnit XML, HTML, JSON, Mermaid, and exit-code gates.

---

## Core Pillars

### 1. Modular Real-Time TUI, Dynamic CRDs & Stern-Grade Logs

- **Event-Driven Data Layer**: Background `SharedInformer` cache + debounced Watch coalescer with instant resource updates, automatic `403` namespace-scoped fallback, and `--no-watch` polling fallback.
- **Dynamic CRD Discovery**: Automatically discovers CustomResourceDefinitions at runtime, projects `additionalPrinterColumns`, and lets you jump straight to any CRD via the `:` Command Palette.
- **Stern-Grade Aggregated Log Viewer**: Stream logs concurrently across Pods, Deployments, ReplicaSets, StatefulSets, DaemonSets, and Jobs with a virtualized 20,000-line ring buffer, regex include/exclude (`F`/`K`), JSON raw/compact/pretty mode & field projection (`J`), `--since` time window (`T`), full-context highlight search (`/`/`n`/`N`), and instant paging.
- **Rich Resource Operations**: Split Quick Inspect (`Space`), structured Detail Inspector (`Enter`/`d`), syntax-highlighted YAML (`y`), live Pod Exec shell (`x`), Scale (`s`), Rollout Restart (`R`), Node Cordon/Uncordon (`o`), ServiceAccount & kubeconfig issuance (`a`/`B`/`T`/`I`), plus 4 built-in themes (`catppuccin-mocha`, `dracula`, `nord`, `light-high-contrast`) and custom YAML skins/views/plugins.

### 2. Pure-Go RBAC Attack Path Graph & Governance (`k666s rbac`)

- **In-Memory Multi-Hop Escalation Graph**: Evaluates **16 privilege escalation & lateral-movement rule classes (`RBAC-001`..`RBAC-016`)**—including wildcard admin, `impersonate`, `bind`/`escalate`, binding & role mutation, aggregated ClusterRole label injection, pod/workload creation, `pods/exec`, secret reads, CSR approval, and node/admission vectors—with implicit group inheritance and opt-in metadata-only legacy SA token inspection (`--inspect-secret-meta`).
- **Greedy Min-Cut Top-K Choke Points**: Pinpoints the smallest set of RBAC edges whose removal breaks the maximum number of attack paths to cluster-admin sinks, generating non-destructive remediation previews and patches.
- **Least-Privilege Policy Generator & GitOps Diff**: Generate non-wildcard Role/ClusterRole manifests (`gen`, `--tighten`), run instant in-memory reverse lookups (`who-can`), render compact permission matrices (`matrix`), capture sanitized RBAC snapshots (`snapshot`), and run **GitOps What-If Diffs** (`diff`) before merging RBAC PRs.
- **Export Anywhere**: Output as `table`, `json`, `md`, Graphviz `dot`, `mermaid`, or `sarif` — or explore interactively inside the 4-tab **RBAC Audit** TUI (`A` or `:rbac`).

### 3. Pluggable 5-Pillar Diagnostics & Anonymized AI Explain (`k666s doctor`)

- **51 Built-In Rules Across 5 Pillars**:
  - **Availability (15 rules)**: `Node NotReady`, resource pressure, `FailedScheduling`, `ImagePullBackOff`, `OOMKilled`, `CrashLoopBackOff`, degraded workloads, failing webhooks, HPA limits, PVC/PV faults.
  - **Reliability (11 rules)**: missing/misconfigured probes, single-replica SPOFs, missing or deadlocked PDBs, risky rollout strategies, naked pods, version skew, missing ConfigMap/Secret refs.
  - **Efficiency (9 rules)**: missing requests/limits, high burst ratios, live CPU/memory saturation, node overcommit, saturated ResourceQuotas, orphaned PVCs.
  - **Network (7 rules)**: empty Service endpoints, `targetPort` mismatch, broken Ingress backends, missing/expiring Ingress TLS certs, orphaned NetworkPolicies, Egress policies blocking DNS (port 53), pending LoadBalancers.
  - **Security (9 rules)**: privileged/host-namespace pods, root/escalation containers, dangerous capabilities, missing `readOnlyRootFilesystem`/seccomp, `:latest` tags, dangling RBAC, over-privileged bindings.
- **Causal Root-Cause Correlation & A–F Scorecard**: Groups cascading symptoms (e.g., `Node NotReady` → `Pod Pending` → `Service No Endpoints`) into weighted causal chains, supports 3 profiles (`triage`, `audit`, `strict`), Spinach-style YAML exclusions (`.k666s-diag.yaml`), 6 report formats (`table`/`json`/`md`/`sarif`/`junit`/`html`), and CI/CD gates (`--fail-on`, `--min-score`).
- **Opt-In Deterministically Anonymized AI Explain**: Enrich top findings with root-cause remediation advice via OpenAI-compatible endpoints or local **Ollama** (`--explain`), with deterministic scrubbing of cluster names, IPs, URLs, and tokens—auditable beforehand via `--explain-dry-run`.

### 4. Incident Response, Compliance, Forensics & CO-RE eBPF (`k666s ir`)

- **Data-Driven YAML + Google CEL Policy Engine**: **29 built-in rules** mapped to **MITRE ATT&CK for Containers**, **NSA-CISA Kubernetes Hardening Guide**, and **CIS Kubernetes Benchmark 1.8**, with `NonSuppressible` redline locks (`K6S-RBAC-001`, `K6S-RBAC-002`), custom rule packs, and SARIF 2.1.0 export.
- **Concurrent Runtime Triage & 6-Dimensional IOC Hunting**: Sweep multiple Pods and Nodes concurrently across contexts for fileless `memfd` execution, masquerading kernel threads, RCE process trees, elevated `CapEff`, IMDS/raw sockets, and persistence artifacts. Supports opt-in **PSA-adapted Ephemeral Debug Containers** for distroless/scratch pods and an opt-in **least-privilege CO-RE eBPF short-window probe** (`cmd/k666s-ebpf-probe`, Linux ≥ 5.8 BTF).
- **Chain-of-Custody Forensic Bundles & Offline Audit Logs**: Preserve tamper-evident Pod evidence bundles (`ir collect` + offline `ir verify` with `SHA256SUMS`, `manifest.json`, redacted config metadata, image digest drift, `/proc` telemetry, optional OverlayFS upperdir diff, `.tar.gz`), and stream multi-GB offline Kubernetes Audit Logs (Raw / EKS / GKE / ACK, `.gz`) into correlated timelines or Timesketch / ECS / CSV exports.
- **Safe, Reversible Containment**: Isolate compromised Pods without destroying volatile memory/filesystem evidence via CNI-aware `ir quarantine` (Additive NetworkPolicy conflict detection, reversible `--detach-from-services`, and `--cni-native-deny` for Calico/Cilium) and `ir suspend` for suspicious CronJobs.

---

## Architecture

```mermaid
flowchart LR
    K8S["Kubernetes APIs<br/>(Multi-Context kubeconfig)"] --> DATA
    AUDIT["Offline Audit Logs /<br/>GitOps Manifests"] --> IR
    AUDIT --> RBAC

    subgraph BIN["k666s Single Static Go Binary (Zero kubectl / Zero External DB)"]
        DATA["Real-Time Data Layer<br/>SharedInformer · Watch Coalescer<br/>403 Fallback · Dynamic CRDs · Stern Logs"]
        TUI["Modular TEA TUI<br/>Overview · Resources · Health<br/>RBAC Audit · IR Hunt · Logs"]
        DIAG["Diagnostics Engine<br/>51 Rules · 5 Pillars · Causal Graph<br/>A-F Score · Anonymized AI"]
        RBAC["RBAC Graph Engine<br/>16 Escalation Rules · Min-Cut<br/>Who-Can · Policy Gen · Diff"]
        IR["IR & Forensics Engine<br/>29 YAML+CEL Rules · Live Hunt<br/>CO-RE eBPF · Chain-of-Custody"]

        DATA --> TUI
        DATA --> DIAG
        DATA --> RBAC
        DATA --> IR
        DIAG --> TUI
        RBAC --> TUI
        IR --> TUI
    end

    TUI --> TERM["Interactive Terminal UI<br/>4 Themes · Skins · Plugins"]
    DIAG --> REPORTS["CI/CD & Security Reports<br/>SARIF 2.1.0 · HTML · JUnit · JSON · MD"]
    RBAC --> GRAPH["Attack Path Exports<br/>Mermaid · Graphviz DOT · Patch YAML"]
    IR --> EVIDENCE["Forensic Artifacts<br/>SHA256SUMS .tar.gz · Timesketch · ECS"]
```

---

## Installation

### Option 1: Pre-Built Release Binaries (Recommended)

Download the archive for your platform from the [v0.1.0 Release](https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0):

```bash
# macOS (Apple Silicon)
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_darwin_arm64.tar.gz
tar -xzf k666s_v0.1.0_darwin_arm64.tar.gz
sudo mv k666s /usr/local/bin/

# Linux (amd64)
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_linux_amd64.tar.gz
tar -xzf k666s_v0.1.0_linux_amd64.tar.gz
sudo mv k666s /usr/local/bin/

# Verify binary checksum against SHA256SUMS.txt
curl -fsSLO https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

Available artifacts: `darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, and `windows_amd64` (`.zip`).

### Option 2: Build from Source (Go 1.24+)

```bash
git clone https://github.com/Sunmedalia/k666s.git
cd k666s
make build        # builds ./bin/k666s
make install      # installs to $GOPATH/bin/k666s
```

> **Optional (Linux ≥ 5.8 BTF)**: Build the companion CO-RE eBPF short-window host probe with `go build ./cmd/k666s-ebpf-probe`.

### Launch the TUI

```bash
# Default interactive TUI (reads $KUBECONFIG or ~/.kube/config)
k666s

# Production-safe read-only mode (blocks all mutating actions and write plugins)
k666s --readonly

# Specify context, namespace, and color theme
k666s --context prod-us-east -n payments --skin dracula
```

---

## CLI Suite

### Diagnostics (`k666s doctor`)

```bash
# Run full 5-pillar audit and print A-F health scorecard
k666s doctor

# Fast incident triage across all contexts
k666s doctor --profile triage --all-contexts

# Export SARIF / HTML / JUnit reports with CI/CD quality gates
k666s doctor --profile strict --format sarif -o doctor.sarif --fail-on critical --min-score 80
k666s doctor --format html -o cluster-health.html

# Preview anonymized AI prompt (zero network traffic), then explain with local Ollama
k666s doctor --explain --explain-dry-run --explain-provider ollama --explain-model qwen2.5:14b
k666s doctor --explain --explain-provider ollama --explain-endpoint http://127.0.0.1:11434/v1 --explain-model qwen2.5:14b

# Generate a Spinach-style .k666s-diag.yaml exclusion config template
k666s doctor --init-config > .k666s-diag.yaml
```

### RBAC Attack Path Graph (`k666s rbac`)

```bash
# Full RBAC governance & multi-hop privilege escalation scan
k666s rbac scan

# Compute shortest weighted attack paths and export Mermaid diagram
k666s rbac paths --format mermaid -o attack-paths.mmd

# Instant in-memory reverse RBAC lookup
k666s rbac who-can create pods/exec -n production

# Compute Greedy Min-Cut Top-K Choke Points & remediation commands
k666s rbac choke-points

# Tighten an over-privileged Role/ClusterRole into least-privilege non-wildcard YAML
k666s rbac gen --tighten ClusterRole/ci-deployer

# Capture sanitized baseline snapshot & run GitOps What-If diff against PR manifests
k666s rbac snapshot -o baseline.json
k666s rbac diff baseline.json --apply-manifests ./k8s/rbac-pr/ --fail-on-new-path
```

### Incident Response & Forensics (`k666s ir`)

```bash
# Control-plane MITRE ATT&CK / NSA-CISA / CIS K8s 1.8 compliance scan + SARIF export
k666s ir scan --format sarif -o ir-scan.sarif

# Inspect built-in and custom YAML+CEL rules & NonSuppressible redlines
k666s ir rules list

# Concurrent multi-Pod / multi-Node live runtime triage & IOC hunting
k666s ir hunt -n production

# Correlate control-plane timeline with offline Kubernetes Audit Logs (.json / .gz)
k666s ir timeline --audit-log ./kube-audit.json.gz

# Preserve tamper-evident Chain-of-Custody Pod evidence bundle & verify offline
k666s ir collect production/suspicious-pod-abc12 --archive -o ./evidence/
k666s ir verify ./evidence/suspicious-pod-abc12.tar.gz

# CNI-aware Pod containment (reversible, preserves volatile evidence)
k666s ir quarantine production/suspicious-pod-abc12 --detach-from-services
k666s ir unquarantine production/suspicious-pod-abc12
```

---

## TUI Shortcuts

Press `?` anywhere inside `k666s` to open the live shortcut overlay.

<details open>
<summary><strong>Global Navigation & Workspaces</strong></summary>

| Key | Action |
| :--- | :--- |
| `1` – `9`, `0` | Instant jump: `1` Overview · `2` Health · `0` IR Hunt · `3` Pods · `4` Deploy · `5` Svc · `6` CM · `7` Nodes · `8` Events · `9` SA |
| `:` | Open fuzzy Command Palette (`:pods`, `:crds`, `:rbac`, `:ns`, `:ctx`, `:logs`, `:skin`) |
| `h` / `l` or `←` / `→` | Switch tabs (Detail, Health, RBAC, IR), switch Quick Inspect panes, or Sidebar ↔ Main |
| `j` / `k` or `↑` / `↓` | Move cursor / scroll (circular wrap-around); `g` top, `G` bottom, `PgUp`/`PgDn` page |
| `Tab` / `Shift+Tab` / `[` | Cycle focus (Main / Quick Left / Quick Right / Sidebar) / Collapse sidebar |
| `n` / `c` / `r` | Switch Namespace / Switch Context / Force refresh |
| `?` / `q` / `Ctrl+C` | Help modal / Back or Quit |

</details>

<details>
<summary><strong>Table Filtering, Inspection & Operations</strong></summary>

| Key | Action |
| :--- | :--- |
| `/` / `!` | Live keyword filter / Toggle abnormal-only resources |
| `S` / `O` | Column Sort Mode (`h`/`l` pick column, `Space` sort/flip) / Flip ASC ↔ DESC |
| `Space` | Toggle bottom split Quick Inspect (`Tab` or `h`/`l` switch panes, `Enter` jump relation) |
| `Enter` / `d` / `y` | Structured Detail Inspector / Syntax-highlighted YAML |
| `l` / `L` | Jump straight to Stern-grade aggregated Logs |
| `x` / `s` / `R` / `o` | Pod Shell (`exec`) / Scale replicas / Rollout Restart / Node Cordon |
| `a` / `B` / `T` / `I` | Create SA / Bind Role / Issue SA Token & kubeconfig / `Can-I` check |

</details>

<details>
<summary><strong>Stern-Grade Log Viewer</strong></summary>

| Key | Action |
| :--- | :--- |
| `h` / `l` or `←` / `→` | Previous / Next log page (also `PgUp`/`PgDn`, `[`/`]`) |
| `/` / `n` / `N` | Highlight search (full context preserved) / Next or Prev match |
| `F` / `K` / `T` | Regex include/exclude filter / JSON field projection / `--since` window |
| `f` / `p` / `C` / `J` | Toggle Follow / Previous container / Cycle container / JSON mode (Raw / Compact / Pretty) |

</details>

<details>
<summary><strong>Health (`2`), RBAC Audit (`A` / `:rbac`) & IR Hunt (`0`)</strong></summary>

| Workspace | Key | Action |
| :--- | :--- | :--- |
| **Health (`2`)** | `P` / `f` / `p` / `J` | Cycle Profile (`triage`/`audit`/`strict`) / Severity & Pillar filter / Causal chain jump |
| **Health (`2`)** | `i` / `E` / `X` | Mute finding / Export report / Trigger anonymized AI Explain |
| **RBAC (`A`)** | `A` / `W` / `R` / `G` | Open RBAC Audit / Who-Can Lookup / Remediation Preview / Policy Gen |
| **IR Hunt (`0`)** | `F` / `H` / `M` / `W` | Filter (All/CRIT+HIGH/MITRE/NSA/CIS) / Live Runtime Hunt / Multi-Cluster / Timeline Window |
| **IR Hunt (`0`)** | `Q` / `B` / `E` | CNI-aware Quarantine (`d`: detach labels, `c`: CNI native deny) / Evidence Bundle / Export MD Report |

</details>

---

## Configuration & Skins

`k666s` works **zero-config** out of the box. Optional user configuration lives under `$XDG_CONFIG_HOME/k666s` (default `~/.config/k666s`):

```text
~/.config/k666s/
├── config.yaml        # Default skin, watch/refresh interval, log buffer limits
├── views.yaml         # Custom table columns & default sort order per resource/GVR
├── plugins.yaml       # Custom keyboard-bound external commands (blocked under --readonly)
├── skins/<name>.yaml  # Custom Lip Gloss color palette overrides
├── diag.yaml          # Global Spinach-style diagnostic exclusions (or ./.k666s-diag.yaml)
└── ir.yaml            # Custom YAML+CEL IR rules, framework exceptions, and whitelist
```

Built-in themes selectable via `--skin` or `:skin`: `catppuccin-mocha` (default), `dracula`, `nord`, and `light-high-contrast`.

```yaml
# Example ~/.config/k666s/config.yaml
skin: catppuccin-mocha
noWatch: false
refreshInterval: 4s
logs:
  maxLines: 20000
  maxStreams: 32
  defaultJsonFields: ["level", "msg", "err"]
```

---

## Development & Verification

```bash
go vet ./...
go test -race -count=1 ./...
make build
```

---

<p align="center">
  <img src="assets/logo.svg" alt="k666s emblem" width="56" />
</p>

<p align="center">
  Built with Go, Bubble Tea, Lip Gloss, Google CEL, and Kubernetes <code>client-go</code>.<br/>
  If <strong>k666s</strong> saves you time during an incident or cluster audit, consider giving the repo a ⭐!
</p>
