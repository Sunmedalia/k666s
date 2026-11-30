# k666s

A single-binary, English-UI Kubernetes management, RBAC administration, and troubleshooting TUI written in **Go + Bubble Tea + client-go** (zero `kubectl` dependency).

## Key Features

- **Clean English TUI**: 100% English terminal interface (no CJK width/font glitches), 3-zone adaptive layout (health header + collapsible numbered sidebar 1–9 + main workspace + contextual footer).
- **Ordered Resource Navigation (1–9)**:
  1. `Overview` — Cluster KPIs, node CPU/Mem/Pod bars, recent Warning events
  2. `Health` — Built-in diagnostics with root cause & actionable hints
  3. `Pods` (+ `4 Deployments`, `StatefulSets`, `DaemonSets`, `Jobs`, `CronJobs`)
  4. `Services` (`5`), `Ingresses`, `Endpoints`, `NetworkPolicies`
  5. `ConfigMaps` (`6`), `Secrets`, `PVCs`, `PVs`, `StorageClasses`
  6. `Nodes` (`7`), `Namespaces`, `Events` (`8`)
  7. `ServiceAccounts` (`9`), `Roles`, `ClusterRoles`, `RoleBindings`, `ClusterRoleBindings` (at bottom)
- **Smart Table Sorting & Filtering**:
  - `S` cycles the sort column (indicated by `▲` / `▼` in headers) and `O` toggles Ascending / Descending order (numeric & timestamp aware).
  - `/` live keyword filter and `!` abnormal-only toggle.
- **Paginated Log Viewer & Highlight Search**:
  - Dedicated pagination (`<-/->`, `PgUp/PgDn`, `[/]`, `b/Space`, `g/G`) with live `PAGE X/Y` indicator.
  - Highlight-only search (`/`) preserving full log context + `n`/`N` jump to next/previous match.
  - Colorized timestamps, container labels, log levels, Pretty JSON (`J`), Follow (`f`), Previous crash logs (`p`), multi-container switching (`C`), ANSI-safe line wrap (`w`), and save to file (`S`).
- **Clear Config, YAML & Secret Inspection**:
  - Syntax-highlighted YAML with line numbers, compact mode (`m`, hides `managedFields`/`status`), and `$EDITOR` editing (`E`).
  - Split-pane ConfigMap / Secret viewer with masked secrets by default and one-key Base64 decode toggle (`b`).
- **SA & RBAC Administration**:
  - Effective permissions aggregation on ServiceAccounts and color-coded high-risk rule highlighting on Roles/ClusterRoles.
  - Create SA (`a`), Bind Role/ClusterRole (`B`), issue 24h TokenRequest JWT & export standalone `kubeconfig-sa-*.yaml` (`T`), and interactive `Can-I` (`I`, via `SubjectAccessReview`).
- **Safe Cluster Operations**:
  - Native SPDY container shell (`x`), Scale (`s`), Rollout Restart (`R`), Node Cordon/Uncordon (`o`), Delete (`Ctrl+D`) — all guarded by confirmation modals and `--readonly`.

## Build & Run

```bash
# Build to ./bin/k666s
make build

# Or install to $GOPATH/bin
make install

# Launch TUI
./bin/k666s --context k8s-local-vm

# Launch in read-only mode
./bin/k666s --context k8s-local-vm --readonly

# Non-interactive cluster & RBAC diagnostics
./bin/k666s doctor --context k8s-local-vm
```

## Shortcut Cheat Sheet

| Scope | Keys | Action |
| --- | --- | --- |
| **Global** | `Tab` / `[` | Toggle sidebar focus / collapse sidebar |
| | `1` ~ `9` | Jump: `1 Overview` `2 Health` `3 Pods` `4 Deploy` `5 Svc` `6 CM` `7 Nodes` `8 Events` `9 SA` |
| | `n` / `c` / `r` / `?` / `q` | Namespace / Context / Refresh / Help / Back or Quit |
| **Table** | `Space` | Toggle bottom split Quick Inspect (Left: Images & Command \| Right: Relations + `Enter` jump) |
| | `S` -> `<-/->` -> `Space` | Enter Sort Mode -> pick column -> `Space` to sort/flip ASC ▲ / DESC ▼ (`Enter` done) |
| | `/` / `!` / `Esc` | Filter / Abnormal-only / Clear filter |
| | `Enter` / `l` / `y` | Details / Logs / YAML |
| **Logs** | `<-/->` / `PgUp/PgDn` / `g/G` | Previous/Next page / First/Last page |
| | `/` / `n` / `N` | Highlight search / Next or Prev match |
| | `f` / `p` / `C` / `J` / `w` / `t` / `S` | Follow / Previous / Container / Pretty JSON / Wrap / Tail / Save |
| **Config** | `m` / `b` / `E` | Compact YAML / Reveal Secret / Edit in `$EDITOR` |
| **Ops & RBAC** | `x` / `s` / `R` / `o` / `Ctrl+D` | Exec / Scale / Restart / Cordon / Delete |
| | `a` / `B` / `T` / `I` | New SA / Bind Role / Issue Token & Export / Can-I Check |
