# Linux eBPF Notes

The tested part of this repository is the Go userspace engine. The `bpf/rootwatch.bpf.c` file is a Linux-only probe sketch that documents where a production collector would attach.

Recommended lab environment:

- Ubuntu 24.04 or Debian 12 VM
- Linux kernel 6.x with BTF enabled
- clang/llvm
- bpftool
- libbpf headers, or a cilium/ebpf generation workflow
- root privileges or the required BPF capabilities

Suggested build path:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
clang -O2 -g -target bpf -c bpf/rootwatch.bpf.c -o rootwatch.bpf.o
```

The ring-buffer record should be normalized into this NDJSON shape before it is passed to the Go rule engine:

```json
{"ts":"2026-06-24T09:16:10Z","type":"connect","pid":1555,"uid":33,"comm":"bash","path":"/bin/bash","dst_ip":"203.0.113.10","dst_port":4444,"protocol":"tcp"}
```

## Safety boundaries

Use this only on systems you own or are explicitly authorized to assess. Rootwatch is defensive monitoring code: it does not hide processes, load kernel modules, install persistence, exploit services, or bypass controls.

