# Architecture

Rootwatch is split into two layers:

1. Kernel event source: eBPF probes emit exec, open and connect events into a ring buffer.
2. Userspace pipeline: normalized events are evaluated by deterministic rules, then exported as reports and Prometheus metrics.

```mermaid
flowchart LR
  A["exec/open/connect probes"] --> B["ring buffer"]
  B --> C["normalizer"]
  C --> D["rule engine"]
  D --> E["JSON / HTML / text reports"]
  D --> F["Prometheus metrics"]
```

The repository ships a portable replay mode so the detection logic can be tested on any developer machine. A real Linux collector should feed events in the same NDJSON shape used by `examples/events.ndjson`.

## Detection model

Rules are deliberately simple and auditable:

- hidden process: an executed process is marked as not visible in procfs
- temp exec: process image starts under `/tmp`, `/var/tmp`, `/dev/shm` or `/run/user`
- service shell: service parent such as `nginx` or `postgres` starts a shell
- sensitive write: write-like open flags on paths such as `/etc/ld.so.preload`
- suspicious egress: outbound connect to a suspicious port baseline

The aim is not to replace EDR. It is a compact lab for building kernel-event detection intuition and for validating defensive rules against fixtures.

