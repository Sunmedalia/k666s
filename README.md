<p align="center">
  <img src="assets/banner.svg" alt="k666s — All-in-One Kubernetes Terminal Command Center" width="100%" />
</p>

<h3 align="center">Operate · Diagnose · Audit RBAC · Respond to incidents — from one terminal, one binary.</h3>

<p align="center">
  <a href="https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/release-v0.1.0-38BDF8?style=for-the-badge&logo=github&logoColor=white" alt="Release v0.1.0" /></a>
  <img src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/client--go-v0.31.4-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white" alt="client-go v0.31.4" />
  <br/>
  <img src="https://img.shields.io/badge/kubectl-not%20required-34D399?style=for-the-badge" alt="kubectl not required" />
  <img src="https://img.shields.io/badge/CGO-disabled-F59E0B?style=for-the-badge" alt="CGO disabled" />
  <img src="https://img.shields.io/badge/macOS%20·%20Linux%20·%20Windows-818CF8?style=for-the-badge" alt="macOS · Linux · Windows" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README_CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#cookbook">CLI Cookbook</a> ·
  <a href="#cicd">CI/CD</a> ·
  <a href="#shortcuts">Shortcuts</a> ·
  <a href="#config">Config</a> ·
  <a href="#safety">Safety</a>
</p>

---

**k666s** is a keyboard-driven Kubernetes command center that folds five everyday tools — a live cluster TUI, a multi-pod log tailer, a cluster linter, an RBAC attack-path analyzer, and an incident-response toolkit — into **one static Go binary**. It needs no `kubectl`, no graph database, and nothing installed in the cluster: point it at a kubeconfig and go.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│  k666s            →  live TUI · CRDs · exec · scale · Stern-grade logs       │
│  k666s doctor     →  51 health rules · 5 pillars · A–F score · CI gates      │
│  k666s rbac       →  16 escalation classes · attack paths · choke points     │
│  k666s ir         →  29 YAML+CEL rules · live hunt · forensics · quarantine   │
└──────────────────────────────────────────────────────────────────────────────┘
```

<a id="quick-start"></a>

## ⚡ Quick Start

```bash
# 1. Install (Linux amd64 shown — see Installation for other platforms)
curl -fsSL https://github.com/Sunmedalia/k666s/releases/download/v0.1.0/k666s_v0.1.0_linux_amd64.tar.gz | tar -xz
sudo mv k666s /usr/local/bin/

# 2. Open the TUI against your current kubeconfig context — read-only, so nothing can change
k666s --readonly

# 3. Or go headless
k666s doctor                 # cluster health scorecard
k666s rbac scan              # privilege-escalation paths
k666s ir scan                # MITRE / NSA-CISA / CIS compliance scan
```

> [!TIP]
> Press <kbd>?</kbd> anywhere in the TUI for the live shortcut overlay, and <kbd>:</kbd> for the fuzzy command palette.

---

<a id="features"></a>

## ✨ What You Get

<table>
<tr>
<td width="50%" valign="top">

### 🖥️ Real-Time TUI
`k666s`

- `SharedInformer` cache with debounced Watch updates; falls back to namespace-scoped Watch on HTTP `403`, or to polling with `--no-watch`
- **Dynamic CRD discovery** with `additionalPrinterColumns`, reachable from the `:` palette
- **Stern-grade logs** across Pods / Deployments / StatefulSets / DaemonSets / Jobs: 20k-line ring buffer, regex filters, JSON projection, `--since` windows
- Quick Inspect, Detail view, YAML, `exec` shell, scale, rollout restart, cordon, ServiceAccount + kubeconfig issuance
- 4 built-in themes plus custom skins, views and plugins

</td>
<td width="50%" valign="top">

### 🩺 Cluster Diagnostics
`k666s doctor`

- **51 rules** across 5 pillars — Availability (15), Reliability (11), Efficiency (9), Network (7), Security (9)
- **Causal root-cause chains**, e.g. `Node NotReady → Pod Pending → Service has no endpoints`
- **A–F scorecard** with `triage` / `audit` / `strict` profiles and YAML exclusions
- Reports as `table`, `json`, `md`, `sarif`, `junit`, `html`
- Optional **AI explanations** (OpenAI-compatible or local Ollama) with deterministic anonymization, previewable offline via `--explain-dry-run`

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🕸️ RBAC Attack Paths
`k666s rbac`

- Pure-Go in-memory graph covering **16 escalation classes** (`RBAC-001`…`RBAC-016`): wildcards, `impersonate`, `bind`/`escalate`, aggregated ClusterRoles, `pods/exec`, secret reads, CSR approval, node and admission vectors
- **Greedy min-cut choke points** — the fewest edges to remove to break the most paths to cluster-admin
- `who-can`, permission `matrix`, least-privilege `gen --tighten`
- `snapshot` + **GitOps what-if `diff`** to gate RBAC pull requests
- Export to `table`, `json`, `md`, `dot`, `mermaid`, `sarif`

</td>
<td width="50%" valign="top">

### 🚨 Incident Response
`k666s ir`

- **29 YAML + CEL rules** mapped to MITRE ATT&CK for Containers, NSA-CISA hardening guide and CIS Benchmark 1.8, with `NonSuppressible` redlines
- **Live hunt** across Pods and Nodes: `memfd` execution, fake kernel threads, RCE process trees, elevated `CapEff`, IMDS access, persistence, custom IOCs
- **Chain-of-custody bundles** (`SHA256SUMS`, `manifest.json`, `.tar.gz`) with offline `ir verify`
- **Audit-log timelines** (Raw / EKS / GKE / ACK, `.gz`) → Timesketch, ECS, CSV
- **Reversible containment**: CNI-aware `quarantine`, CronJob `suspend`
- Optional CO-RE **eBPF** node probe (Linux ≥ 5.8 with BTF)

</td>
</tr>
</table>

### Why one binary?

| You'd normally reach for… | …to do this | k666s |
| :--- | :--- | :--- |
| `k9s` + `kubectl` | Browse and operate resources, CRDs | `k666s` |
| `stern` + `jq` | Tail and filter logs across many pods | `k666s` → <kbd>l</kbd> |
| `popeye` / scripts | Lint cluster health, gate CI | `k666s doctor` |
| `krane` / `rbac-tool` + Neo4j | Find privilege-escalation paths | `k666s rbac` |
| `kubescape` + triage scripts | Compliance, hunting, evidence | `k666s ir` |

All of it is built on `client-go`, Bubble Tea, Lip Gloss and `cel-go`, compiled with `CGO_ENABLED=0`, so you can copy it onto a bastion host and run it.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    K8S["☸️ Kubernetes APIs<br/>multi-context kubeconfig"] --> DATA
    OFF["📄 Offline inputs<br/>audit logs · GitOps manifests"] --> IR
    OFF --> RBAC

    subgraph BIN["k666s — single static binary"]
        DATA["Data layer<br/>SharedInformer · Watch coalescer<br/>403 fallback · CRDs · log streams"]
        TUI["TUI<br/>Overview · Resources · Health<br/>RBAC Audit · IR Hunt · Logs"]
        DIAG["Diagnostics<br/>51 rules · causal graph · A–F score"]
        RBAC["RBAC graph<br/>16 classes · min-cut · who-can · diff"]
        IR["IR & forensics<br/>29 CEL rules · hunt · eBPF · custody"]
        DATA --> TUI & DIAG & RBAC & IR
        DIAG & RBAC & IR --> TUI
    end

    DIAG --> R1["SARIF · JUnit · HTML · JSON · MD"]
    RBAC --> R2["Mermaid · DOT · patch YAML"]
    IR --> R3["Evidence .tar.gz · Timesketch · ECS"]
```

---

<a id="install"></a>

## 📦 Installation

<details open>
<summary><strong>macOS / Linux — prebuilt binary (recommended)</strong></summary>

Pick your platform from the [v0.1.0 release](https://github.com/Sunmedalia/k666s/releases/tag/v0.1.0): `darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`.

```bash
VERSION=v0.1.0
PLATFORM=darwin_arm64        # or darwin_amd64 / linux_amd64 / linux_arm64
BASE=https://github.com/Sunmedalia/k666s/releases/download/$VERSION

curl -fsSLO "$BASE/k666s_${VERSION}_${PLATFORM}.tar.gz"
curl -fsSLO "$BASE/SHA256SUMS.txt"

# Verify the checksum (use `sha256sum -c --ignore-missing` on Linux)
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

tar -xzf "k666s_${VERSION}_${PLATFORM}.tar.gz"
sudo mv k666s /usr/local/bin/
k666s version
```

</details>

<details>
<summary><strong>Windows — prebuilt binary</strong></summary>

```powershell
$Version = "v0.1.0"
Invoke-WebRequest "https://github.com/Sunmedalia/k666s/releases/download/$Version/k666s_${Version}_windows_amd64.zip" -OutFile k666s.zip
Expand-Archive k666s.zip -DestinationPath "$env:LOCALAPPDATA\k666s"
# Add "$env:LOCALAPPDATA\k666s" to your PATH, then:
k666s version
```

</details>

<details>
<summary><strong>From source (Go 1.24+)</strong></summary>

```bash
git clone https://github.com/Sunmedalia/k666s.git && cd k666s
make build      # → ./bin/k666s
make install    # → $GOPATH/bin/k666s
```

</details>

<details>
<summary><strong>Optional: CO-RE eBPF node probe</strong></summary>

The probe used by `k666s ir hunt --deep-node --node-mode=ebpf` is a separate Go module so the main binary stays CGO-free. It needs clang/LLVM and libbpf, so build it as a container image:

```bash
cd cmd/k666s-ebpf-probe
docker build -t <registry>/k666s-ebpf-probe:<tag> .
docker push  <registry>/k666s-ebpf-probe:<tag>
```

Then point `--ebpf-image` (or `ebpfImage` in `ir.yaml`) at it. Air-gapped builds and probe internals are covered in [`cmd/k666s-ebpf-probe/README.md`](cmd/k666s-ebpf-probe/README.md).

</details>

### Launching the TUI

```bash
k666s                                              # $KUBECONFIG or ~/.kube/config, all namespaces
k666s --readonly                                   # block every mutating action and write plugin
k666s --context prod-us-east -n payments --skin dracula
k666s --no-watch --refresh 10s                     # polling mode for restricted clusters
```

| Global flag | Default | Description |
| :--- | :--- | :--- |
| `--kubeconfig` | `$KUBECONFIG` or `~/.kube/config` | Kubeconfig path |
| `--context` | current context | Context override |
| `-n, --namespace` | `all` | Initial namespace |
| `--readonly` | `false` | Refuse all mutations (TUI, plugins, CLI) |
| `--skin` | `catppuccin-mocha` | `catppuccin-mocha`, `dracula`, `nord`, `light-high-contrast`, or a custom skin |
| `--no-watch` / `--refresh` | `false` / `4s` | Disable informers and poll at the given interval |
| `--config` | `$XDG_CONFIG_HOME/k666s` | Config directory or `config.yaml` |

---

<a id="cookbook"></a>

## 📖 CLI Cookbook

<details open>
<summary><strong>🩺 <code>k666s doctor</code> — cluster health</strong></summary>

```bash
k666s doctor                                         # full 5-pillar audit + A–F scorecard
k666s doctor --profile triage --all-contexts         # fast triage across every context
k666s doctor --pillars Security,Network --min-severity warning
k666s doctor --list-rules                            # show all 51 rule IDs (K6D-*)

# Reports
k666s doctor --format html  -o cluster-health.html
k666s doctor --format sarif -o doctor.sarif --profile strict

# Exclusions: generate a commented template, then edit
k666s doctor --init-config > .k666s-diag.yaml

# AI explanations — preview the anonymized prompt first (no network), then send to local Ollama
k666s doctor --explain --explain-dry-run --explain-provider ollama --explain-model qwen2.5:14b
k666s doctor --explain --explain-provider ollama \
  --explain-endpoint http://127.0.0.1:11434/v1 --explain-model qwen2.5:14b
```

For OpenAI-compatible endpoints, the API key is read from `K666S_LLM_API_KEY` (override with `--explain-api-key-env`).

</details>

<details>
<summary><strong>🕸️ <code>k666s rbac</code> — attack paths &amp; governance</strong></summary>

```bash
k666s rbac scan                                      # escalation findings + attack paths
k666s rbac paths --to cluster-admin --format mermaid -o attack-paths.mmd
k666s rbac who-can create pods/exec -n production    # reverse lookup, in memory
k666s rbac matrix --only-risky                       # subject × permission matrix
k666s rbac choke-points --top 5 --emit-patch         # minimal edges to cut, with patches

# Least privilege
k666s rbac gen --tighten ClusterRole/ci-deployer -o ci-deployer.yaml

# GitOps what-if: would this PR open a new attack path?
k666s rbac snapshot -o baseline.json
k666s rbac diff baseline.json --apply-manifests ./k8s/rbac-pr/ --fail-on-new-path
```

</details>

<details>
<summary><strong>🚨 <code>k666s ir</code> — incident response &amp; forensics</strong></summary>

```bash
# Detect
k666s ir scan --framework mitre,cis --format sarif -o ir-scan.sarif
k666s ir rules list                                  # built-in + custom rules, redlines
k666s ir rules validate --policy-dir ./policies      # check custom CEL rules

# Hunt
k666s ir hunt -n production
k666s ir hunt --suspicious-only --ioc-ip 203.0.113.0/24 --ioc-domain evil.example
k666s ir hunt --deep-node --node-mode=ebpf --duration 30s

# Timeline
k666s ir timeline --audit-log ./kube-audit.json.gz
k666s ir timeline --audit-log ./audit/ --audit-only --format timesketch -o timeline.jsonl

# Preserve evidence
k666s ir collect production/suspicious-pod-abc12 --case-id INC-1042 --archive -o ./evidence/
k666s ir verify ./evidence/<context>_production_suspicious-pod-abc12_<timestamp>.tar.gz

# Contain (reversible; leaves the pod running so volatile evidence survives)
k666s ir quarantine   production/suspicious-pod-abc12 --detach-from-services
k666s ir unquarantine production/suspicious-pod-abc12
k666s ir suspend      production/crypto-miner-cron
k666s ir cleanup                                     # remove leftover probe pods
```

</details>

---

<a id="cicd"></a>

## 🔁 CI/CD Integration

Every engine returns a non-zero exit code when its gate trips, so it can fail a pipeline directly.

| Command | Gate flag | Exit code |
| :--- | :--- | :--- |
| `k666s doctor` | `--fail-on critical\|warning\|info\|none` (default `critical`) | `2` |
| `k666s doctor` | `--min-score <0-100>` | `3` |
| `k666s rbac scan` | `--fail-on critical\|high\|medium` | non-zero |
| `k666s rbac diff` | `--fail-on-new-path` | non-zero |
| `k666s ir scan` | `--fail-on critical\|high\|medium\|low` | non-zero |

<details>
<summary>Example: GitHub Actions with SARIF upload to Code Scanning</summary>

```yaml
- name: Cluster health gate
  run: k666s doctor --profile strict --format sarif -o doctor.sarif --fail-on critical --min-score 80

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: doctor.sarif
```

</details>

---

<a id="shortcuts"></a>

## ⌨️ Keyboard Shortcuts

Press <kbd>?</kbd> in the TUI for the full, context-aware list.

<details open>
<summary><strong>Navigation</strong></summary>

| Key | Action |
| :--- | :--- |
| <kbd>1</kbd> Overview · <kbd>2</kbd> Health · <kbd>3</kbd> Pods · <kbd>4</kbd> Deploy · <kbd>5</kbd> Svc · <kbd>6</kbd> CM · <kbd>7</kbd> Nodes · <kbd>8</kbd> Events · <kbd>9</kbd> SA · <kbd>0</kbd> IR Hunt | Jump to view |
| <kbd>:</kbd> | Command palette (`:pods`, `:crds`, `:rbac`, `:ns`, `:ctx`, `:logs`, `:skin`) |
| <kbd>j</kbd>/<kbd>k</kbd> · <kbd>g</kbd>/<kbd>G</kbd> · <kbd>PgUp</kbd>/<kbd>PgDn</kbd> | Move · top/bottom · page |
| <kbd>h</kbd>/<kbd>l</kbd> | Switch tabs / panes |
| <kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd> · <kbd>[</kbd> | Cycle focus (Main / Quick Left / Quick Right / Sidebar) · collapse sidebar |
| <kbd>n</kbd> · <kbd>c</kbd> · <kbd>r</kbd> | Namespace · context · refresh |
| <kbd>?</kbd> · <kbd>q</kbd> · <kbd>Ctrl</kbd>+<kbd>C</kbd> | Help · back · quit |

</details>

<details>
<summary><strong>Resource tables</strong></summary>

| Key | Action |
| :--- | :--- |
| <kbd>/</kbd> · <kbd>!</kbd> | Filter · show only unhealthy |
| <kbd>S</kbd> · <kbd>O</kbd> | Sort mode · flip order |
| <kbd>Space</kbd> · <kbd>Enter</kbd>/<kbd>d</kbd> · <kbd>y</kbd> | Quick Inspect (<kbd>Tab</kbd> or <kbd>h</kbd>/<kbd>l</kbd> switch panes) · detail · YAML |
| <kbd>l</kbd>/<kbd>L</kbd> | Open logs for the selection |
| <kbd>x</kbd> · <kbd>s</kbd> · <kbd>R</kbd> · <kbd>o</kbd> | Exec shell · scale · rollout restart · cordon/uncordon |
| <kbd>Ctrl</kbd>+<kbd>D</kbd> | Delete (with confirmation) |
| <kbd>a</kbd> · <kbd>B</kbd> · <kbd>T</kbd> · <kbd>I</kbd> | ServiceAccounts: create · bind role · issue token/kubeconfig · can-i check |
| <kbd>A</kbd> · <kbd>W</kbd> | On RBAC tables: RBAC Audit · who-can |

</details>

<details>
<summary><strong>Log viewer</strong></summary>

| Key | Action |
| :--- | :--- |
| <kbd>F</kbd> | Filter — space-separated, case-insensitive regexes; prefix with `!` to exclude (`error !healthz`) |
| <kbd>/</kbd> · <kbd>n</kbd>/<kbd>N</kbd> | Highlight search · next/previous match |
| <kbd>J</kbd> · <kbd>K</kbd> | JSON mode (raw → compact → pretty) · choose JSON fields to show |
| <kbd>T</kbd> · <kbd>t</kbd> | Cycle `--since` window · cycle tail length |
| <kbd>f</kbd> · <kbd>p</kbd> · <kbd>C</kbd> | Follow · previous container logs · cycle container |
| <kbd>w</kbd> · <kbd>S</kbd> | Wrap lines · save to file |
| <kbd>h</kbd>/<kbd>l</kbd>, <kbd>[</kbd>/<kbd>]</kbd> | Previous / next page |

</details>

<details>
<summary><strong>Health, RBAC Audit &amp; IR Hunt workspaces</strong></summary>

| Workspace | Keys |
| :--- | :--- |
| **Health** <kbd>2</kbd> | <kbd>P</kbd> profile · <kbd>f</kbd>/<kbd>p</kbd> severity & pillar filter · <kbd>J</kbd> jump along causal chain · <kbd>i</kbd> mute · <kbd>E</kbd> export · <kbd>X</kbd> AI explain |
| **RBAC Audit** <kbd>A</kbd> / `:rbac` | <kbd>W</kbd> who-can · <kbd>R</kbd> remediation preview · <kbd>G</kbd> policy generator |
| **IR Hunt** <kbd>0</kbd> | <kbd>F</kbd> filter (All / CRIT+HIGH / MITRE / NSA / CIS) · <kbd>H</kbd> live hunt · <kbd>M</kbd> multi-cluster · <kbd>W</kbd> timeline window · <kbd>Q</kbd> quarantine · <kbd>B</kbd> evidence bundle · <kbd>E</kbd> export |

</details>

---

<a id="config"></a>

## ⚙️ Configuration

k666s needs no configuration. Optional files live in `$XDG_CONFIG_HOME/k666s` (default `~/.config/k666s`):

```text
~/.config/k666s/
├── config.yaml        # skin, watch/refresh, log buffer limits
├── views.yaml         # per-resource columns and default sort
├── plugins.yaml       # key-bound external commands (write plugins disabled under --readonly)
├── skins/<name>.yaml  # custom color palettes
├── diag.yaml          # doctor exclusions (or ./.k666s-diag.yaml per project)
└── ir.yaml            # custom IR rules, exceptions, registry / probe images
```

```yaml
# ~/.config/k666s/config.yaml
skin: catppuccin-mocha
noWatch: false
refreshInterval: 4s
logs:
  maxLines: 20000
  maxStreams: 32
  defaultJsonFields: ["level", "msg", "err"]
```

---

<a id="safety"></a>

## 🛡️ Safety Model

k666s is designed to be pointed at production.

- **`--readonly` is enforced in the client**, not just hidden in the UI: TUI actions, write plugins and mutating CLI commands are all refused.
- **Secret values are never written to reports or bundles.** RBAC and diagnostics use metadata-only listings (plus TLS expiry for `kubernetes.io/tls` Secrets); `ir collect` hashes referenced Secret keys in memory without persisting raw values (TUI reads a Secret only when explicitly opened).
- **Anything that writes to the cluster is opt-in and named explicitly**: `--deep-node`, `--ephemeral-fallback`, `--include-fs-diff`, `quarantine`, `suspend`. Probe pods are labelled `k666s.io/ir-probe=true` and removed automatically (or with `ir cleanup`).
- **Containment is reversible.** `quarantine` keeps the pod running so memory and filesystem evidence survive; `unquarantine` restores labels and removes the policies.
- **Critical controls can't be silenced.** Redline rules such as `K6S-RBAC-001`/`K6S-RBAC-002` are `NonSuppressible`.
- **AI is opt-in and anonymized.** Cluster names, IPs, URLs and tokens are scrubbed deterministically before any prompt leaves the machine; `--explain-dry-run` shows the exact payload.

---

## 🧑‍💻 Development

```bash
make vet      # go vet ./...
make test     # go test -v -race ./...
make build    # ./bin/k666s
make run      # build and launch
```

<details>
<summary>Project layout</summary>

```text
cmd/k666s/              CLI entry point (root TUI, doctor, rbac, ir)
cmd/k666s-ebpf-probe/   CO-RE eBPF node probe (separate Go module)
internal/k8s/           client-go wrapper, informers, actions, exec, logs
internal/tui/           Bubble Tea app: pages, modals, router, keys, styles
internal/diag/          diagnostics engine, rules, correlator, report formats, AI explain
internal/rbac/          RBAC graph, attack paths, choke points, policy gen, diff
internal/ir/            IR engine, CEL policy engine, hunters, evidence, timeline
internal/config/        config, skins, views, plugins
```

</details>

---

<p align="center">
  <img src="assets/logo.svg" alt="k666s" width="56" />
</p>

<p align="center">
  Built with Go, <a href="https://github.com/charmbracelet/bubbletea">Bubble Tea</a>, <a href="https://github.com/charmbracelet/lipgloss">Lip Gloss</a>, <a href="https://github.com/google/cel-go">CEL</a> and <a href="https://github.com/kubernetes/client-go">client-go</a>.<br/>
  If k666s saved you time during an incident or an audit, a ⭐ helps others find it.
</p>
