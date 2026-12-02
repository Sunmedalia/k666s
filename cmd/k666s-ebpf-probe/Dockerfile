# Multi-stage air-gapped build for k666s CO-RE eBPF short-window forensic probe.
# Produces a tiny scratch-based static Linux binary with embedded CO-RE BPF bytecode
# (requires ZERO kernel headers or clang on target Kubernetes worker nodes).

FROM golang:1.24-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    libbpf-dev \
    linux-libc-dev \
    bpftool \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

# Generate vmlinux.h from build host BTF (or supply a pre-generated bpf/vmlinux.h for offline builds)
RUN if [ ! -f bpf/vmlinux.h ] && [ -f /sys/kernel/btf/vmlinux ]; then \
      bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h; \
    fi

# Install cilium/ebpf only in the Linux CO-RE container image build stage (root k666s binary stays pure Go)
RUN go get github.com/cilium/ebpf@v0.17.1 && \
    go generate -tags ebpf_core ./... && \
    CGO_ENABLED=0 GOOS=linux go build -tags ebpf_core -ldflags="-s -w" -o /out/k666s-ebpf-probe .

FROM scratch
COPY --from=builder /out/k666s-ebpf-probe /k666s-ebpf-probe
ENTRYPOINT ["/k666s-ebpf-probe"]
