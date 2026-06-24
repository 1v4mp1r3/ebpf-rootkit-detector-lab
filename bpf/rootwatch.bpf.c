// SPDX-License-Identifier: MIT
//
// Linux-only eBPF probe sketch for Rootwatch. This file is intentionally kept
// as a documented starting point: the portable Go replay engine is tested in CI,
// while production eBPF builds should pin a target kernel, clang, bpftool and
// libbpf/cilium-ebpf generation workflow.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "MIT";

struct rootwatch_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 type;
    __u32 dst_port;
    char comm[16];
    char path[256];
    char dst_ip[40];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct rootwatch_event *event;
    const char *filename = (const char *)ctx->args[0];
    __u64 id = bpf_get_current_pid_tgid();

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    event->type = 1;
    event->pid = id >> 32;
    event->uid = bpf_get_current_uid_gid();
    event->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_probe_read_user_str(event->path, sizeof(event->path), filename);
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx)
{
    struct rootwatch_event *event;
    const char *filename = (const char *)ctx->args[1];
    __u64 id = bpf_get_current_pid_tgid();

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    event->type = 2;
    event->pid = id >> 32;
    event->uid = bpf_get_current_uid_gid();
    event->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_probe_read_user_str(event->path, sizeof(event->path), filename);
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct trace_event_raw_sys_enter *ctx)
{
    struct rootwatch_event *event;
    __u64 id = bpf_get_current_pid_tgid();

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }

    event->type = 3;
    event->pid = id >> 32;
    event->uid = bpf_get_current_uid_gid();
    event->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

