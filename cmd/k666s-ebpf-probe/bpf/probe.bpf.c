// SPDX-License-Identifier: Apache-2.0
// CO-RE eBPF short-window forensic collector for k666s IR (Linux >= 5.8 with BTF).
// Captures 4 high-signal incident response telemetry streams into a single BPF ring buffer:
//   1. sched/sched_process_exec  (short-lived processes)
//   2. kprobe/tcp_v4_connect     (transient outbound TCP connections)
//   3. kprobe/udp_sendmsg        (port 53 DNS exfiltration / C2 lookups)
//   4. syscalls/sys_enter_openat (SA token / ld.so.preload / shadow / static manifest opens)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EVENT_EXEC 1
#define EVENT_TCP  2
#define EVENT_DNS  3
#define EVENT_OPEN 4

#define AF_INET 2

struct raw_event {
    __u32 event_type;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 src_ip4;
    __u32 dst_ip4;
    __u16 src_port;
    __u16 dst_port;
    char  comm[16];
    char  data[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); /* 4 MiB ring buffer */
} events SEC(".maps");

static __always_inline void fill_common(struct raw_event *e, __u32 etype) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->event_type = etype;
    e->pid = (__u32)(pid_tgid >> 32);
    e->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    }
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct raw_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVENT_EXEC);

    unsigned int fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_str(&e->data, sizeof(e->data), (void *)ctx + fname_off);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(handle_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len) {
    if (!uaddr)
        return 0;
    struct sockaddr_in sin = {};
    bpf_probe_read_kernel(&sin, sizeof(sin), uaddr);
    if (sin.sin_family != AF_INET)
        return 0;

    struct raw_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVENT_TCP);

    e->dst_ip4 = sin.sin_addr.s_addr;
    e->dst_port = __builtin_bswap16(sin.sin_port);
    if (sk) {
        e->src_ip4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
        e->src_port = BPF_CORE_READ(sk, __sk_common.skc_num);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(handle_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len) {
    if (!sk || !msg || len < 17)
        return 0;

    __u16 dport = 0;
    __u32 daddr = 0;
    struct sockaddr_in *sin = BPF_CORE_READ(msg, msg_name);
    if (sin) {
        __u16 fam = BPF_CORE_READ(sin, sin_family);
        if (fam == AF_INET) {
            dport = __builtin_bswap16(BPF_CORE_READ(sin, sin_port));
            daddr = BPF_CORE_READ(sin, sin_addr.s_addr);
        }
    }
    if (dport == 0) {
        dport = __builtin_bswap16(BPF_CORE_READ(sk, __sk_common.skc_dport));
        daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
    }
    if (dport != 53)
        return 0;

    struct raw_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVENT_DNS);
    e->dst_ip4 = daddr;
    e->dst_port = dport;

    const struct iovec *iov = BPF_CORE_READ(msg, msg_iter.__iov);
    if (iov) {
        void *base = BPF_CORE_READ(iov, iov_base);
        if (base) {
            bpf_probe_read_user(&e->data, sizeof(e->data), base);
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    const char *filename = (const char *)ctx->args[1];
    if (!filename)
        return 0;

    struct raw_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, EVENT_OPEN);

    bpf_probe_read_user_str(&e->data, sizeof(e->data), filename);
    bpf_ringbuf_submit(e, 0);
    return 0;
}
