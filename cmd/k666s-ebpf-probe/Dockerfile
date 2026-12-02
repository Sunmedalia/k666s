# Multi-stage build for k666s CO-RE eBPF short-window forensic probe.
# Produces a tiny scratch-based static Linux binary with embedded CO-RE BPF bytecode
# (requires ZERO kernel headers or clang on target Kubernetes worker nodes).
#
# Online build: installs clang/llvm/bpftool and fetches github.com/cilium/ebpf@v0.17.1
# with Go checksum DB verification (GOSUMDB=sum.golang.org).
# Air-gapped build: pre-generate bpf/vmlinux.h, pre-vendor Go modules in ./vendor, and
# build against a pre-baked builder base image containing clang/llvm/libbpf-dev/bpftool.

ARG BUILDER_IMAGE=golang:1.24-bookworm
FROM ${BUILDER_IMAGE} AS builder

ARG TARGETARCH
ARG OFFLINE_BUILD=false

RUN if [ "${OFFLINE_BUILD}" != "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends \
        clang \
        llvm \
        libbpf-dev \
        linux-libc-dev \
        bpftool \
        make \
        && rm -rf /var/lib/apt/lists/*; \
    fi

WORKDIR /src
COPY . .

# Generate vmlinux.h from build host BTF (or supply a pre-generated bpf/vmlinux.h for offline builds)
RUN if [ ! -f bpf/vmlinux.h ] && [ -f /sys/kernel/btf/vmlinux ]; then \
      bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h; \
    fi && \
    test -s bpf/vmlinux.h

# Build Linux CO-RE eBPF binary (root k666s binary remains pure Go with zero libbpf dependency).
# Uses pinned cilium/ebpf v0.17.1 with GOSUMDB verification unless vendor/ is pre-populated for offline builds.
RUN if [ -d vendor ]; then \
      go generate -mod=vendor -tags ebpf_core ./... && \
      CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" go build -mod=vendor -tags ebpf_core -ldflags="-s -w" -o /out/k666s-ebpf-probe .; \
    else \
      GOSUMDB=sum.golang.org go get github.com/cilium/ebpf@v0.17.1 && \
      go mod tidy && \
      go generate -tags ebpf_core ./... && \
      CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH:-amd64}" go build -tags ebpf_core -ldflags="-s -w" -o /out/k666s-ebpf-probe .; \
    fi

FROM scratch
COPY --from=builder /out/k666s-ebpf-probe /k666s-ebpf-probe
ENTRYPOINT ["/k666s-ebpf-probe"]
