# Rootwatch: eBPF Rootkit Detection Lab

Rootwatch is a defensive Linux monitoring lab for spotting rootkit-style signals from kernel events. It focuses on a clean userspace detection pipeline that can be tested anywhere, plus a Linux-only eBPF probe sketch for real exec/open/connect collection.

The project is intentionally safe: no stealth, no persistence, no exploit code, no unauthorized scanning. It is built for blue-team learning, VM labs, and detection engineering practice.

## What it detects

- Processes that are reported by telemetry but not visible through procfs.
- Executables launched from temporary filesystems such as `/tmp` or `/dev/shm`.
- Service processes spawning shells.
- Write-like opens against sensitive paths such as `/etc/ld.so.preload`.
- Outbound connections to suspicious ports from the configured baseline.

## Quick Start

```bash
go test ./...
go run ./cmd/rootwatch replay --events examples/events.ndjson --rules examples/rules.json
go run ./cmd/rootwatch metrics --events examples/events.ndjson --rules examples/rules.json
```

Write reports:

```bash
go run ./cmd/rootwatch replay \
  --events examples/events.ndjson \
  --rules examples/rules.json \
  --json report.json \
  --html report.html \
  --text report.txt
```

Build:

```bash
go build -o bin/rootwatch ./cmd/rootwatch
```

## CLI

```text
rootwatch replay  --events examples/events.ndjson [--rules examples/rules.json] [--json report.json] [--html report.html]
rootwatch metrics --events examples/events.ndjson [--rules examples/rules.json]
rootwatch version
```

`replay` evaluates an NDJSON event stream and produces text, JSON, or HTML output. `metrics` emits Prometheus text exposition for event and finding counts.

## Event Format

Each line is one JSON event:

```json
{"ts":"2026-06-24T09:16:10Z","type":"connect","pid":1555,"ppid":920,"uid":33,"comm":"bash","path":"/bin/bash","dst_ip":"203.0.113.10","dst_port":4444,"protocol":"tcp","container":"web"}
```

Supported event types:

- `exec`
- `open`
- `connect`

The Linux collector should normalize ring-buffer records into the same shape before handing them to the rule engine.

## Architecture

```mermaid
flowchart LR
  A["Linux eBPF probes"] --> B["Ring buffer"]
  B --> C["Userspace normalizer"]
  C --> D["Rule engine"]
  D --> E["JSON / HTML / text reports"]
  D --> F["Prometheus metrics"]
```

The repository ships a portable replay mode so tests and demos work on Windows, macOS, and Linux. The `bpf/rootwatch.bpf.c` file documents the Linux tracepoint direction for an actual eBPF collector.

## Example Output

```text
[critical] Process is not visible through procfs (hidden-process)
  The event stream reports an executed process that does not appear in procfs.
  Event: kworker[1777] exec /tmp/.cache/.kworker
```

## Linux eBPF Lab

See [docs/linux-ebpf.md](docs/linux-ebpf.md) for kernel requirements and a suggested `clang`/`bpftool` workflow.

Recommended environment:

- Ubuntu 24.04 or Debian 12 VM
- Linux kernel 6.x with BTF
- clang/llvm
- bpftool
- libbpf headers or cilium/ebpf generation

## Repository Layout

```text
cmd/rootwatch/        CLI entrypoint
internal/events/      NDJSON event model and reader
internal/rules/       Detection rules and baseline config
internal/report/      Text, JSON and HTML reports
internal/metrics/     Prometheus metric rendering
bpf/                  Linux-only eBPF probe sketch
examples/             Fixture stream and baseline rules
docs/                 Architecture and Linux notes
```

## Safety Scope

Use Rootwatch only on hosts, containers, and VMs you own or are explicitly authorized to monitor. The project is a defensive detection lab and does not include code for hiding processes, loading unauthorized kernel modules, persistence, credential access, or exploitation.

## Development

```bash
go test ./...
go run ./cmd/rootwatch replay --events examples/events.ndjson --rules examples/rules.json
go run ./cmd/rootwatch metrics --events examples/events.ndjson --rules examples/rules.json
```

## License

MIT

