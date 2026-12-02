# k666s-ebpf-probe

Independent, zero-coupling CO-RE eBPF short-window forensic collector submodule for `k666s ir hunt --deep-node --node-mode=ebpf`.

## Design Principles
- **Zero Coupling to Root `k666s`**: Isolated `go.mod` keeps the primary `k666s` binary pure Go (`CGO_ENABLED=0`) and cross-platform across macOS, Linux, and Windows.
- **Least-Privilege Execution**: Runs with `AutomountServiceAccountToken: false` (zero Kubernetes APIServer credentials) and minimal Linux capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`, `CAP_DAC_READ_SEARCH`) instead of blind `privileged: true`.
- **Client-Side Pod Enrichment**: Emits NDJSON events (`exec`, `tcp`, `dns`, `open`) containing cgroup `containerID`; the `k666s` client enriches `containerID -> namespace/pod/container` locally.
- **Graceful Degradation**: Preflights `/sys/kernel/btf/vmlinux` on startup and emits `{"type":"status","btfAvailable":false,"error":"..."}` when unsupported, allowing `k666s` to automatically fall back to the Tier 2A enhanced static `/proc` probe.

## Air-Gapped Build & Registry Push
```bash
cd cmd/k666s-ebpf-probe
docker build -t registry.internal.corp/sec/k666s-ebpf-probe:v0.2.0 .
docker push registry.internal.corp/sec/k666s-ebpf-probe:v0.2.0
```
Then configure `~/.config/k666s/ir.yaml`:
```yaml
imageRegistryPrefix: "registry.internal.corp/sec"
ebpfImage: "k666s-ebpf-probe:v0.2.0"
```
