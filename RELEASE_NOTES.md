# Release v0.1.0

Initial Rootwatch lab release.

## Added

- Go CLI with `replay`, `metrics` and `version` commands.
- NDJSON event parser for exec, open and connect telemetry.
- Defensive rule engine for hidden-process indicators, temp execution, service-spawned shells, sensitive writes and suspicious egress ports.
- JSON, text and polished HTML reports.
- Prometheus text metrics output.
- Linux-only eBPF probe sketch for exec/open/connect tracepoints.
- Example event stream and JSON rule baseline.
- Unit tests and GitHub Actions CI.

