# ci-runner

Lightweight, production-grade CI/CD runner in Go that parses YAML pipeline
definitions and executes steps inside isolated, ephemeral Docker containers.

## Project Layout

| Path | Purpose |
|------|---------|
| `AGENTS.md` | This file – architecture, commands, security invariants |
| `cmd/runner/main.go` | CLI entrypoint, flag parsing, signal handling |
| `internal/config/pipeline.go` | YAML schema, size-bounded loader, validation |
| `internal/engine/docker.go` | Docker client wrapper, hardened container lifecycle |
| `internal/logger/masker.go` | Thread-safe, line-buffered secret-masking `io.Writer` |
| `internal/logger/masker_test.go` | Unit tests for split-chunk secret masking |
| `pipeline.yaml` | Working example pipeline |
| `.gitignore` | Ignored artifacts |

## Build / Vet / Test

```bash
# Initialize / tidy modules
go mod tidy

# Vet all packages
go vet ./...

# Run unit tests with race detector
go test -race ./...

# Build binary (linux/amd64)
go build -o /tmp/ci-runner ./cmd/runner

# Cross-compile for linux/arm64
GOARCH=arm64 go build -o /tmp/ci-runner-arm64 ./cmd/runner
```

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--file` | `pipeline.yaml` | Path to pipeline YAML |
| `--workdir` | `.` | Working directory bind-mounted as `/workspace` |
| `--timeout` | `15m` | Pipeline-level timeout |
| `--version` | – | Print version and exit |

## Security Invariants (CodeQL / CWE Hardened)

- **CWE-22 (Path Traversal):** `--workdir` is resolved via `filepath.Abs` and
  `filepath.EvalSymlinks` before bind-mounting as `/workspace` inside the
  container.
- **CWE-532 (Chunk-Safe Secret Masking):** `internal/logger/masker.go`
  buffers partial lines up to `\n` with a 64 KiB max-line flush cap. Secrets
  and their base64-encoded forms are masked as `***`. Secrets are sorted by
  descending length; empty values are ignored. Thread-safe via `sync.Mutex`.
- **CWE-400 / CWE-770 (Resource & Input Bounds):** `pipeline.yaml` reads are
  capped at 1 MiB via `io.LimitReader`. `HostConfig` sets
  `Privileged: false`, `SecurityOpt: []string{"no-new-privileges:true"}`, and
  `PidsLimit: 512`.
- **Guaranteed Ephemeral Cleanup:** `signal.NotifyContext` (`SIGINT`,
  `SIGTERM`) plus `defer` ensure containers are force-removed
  (`ContainerRemove` with `Force: true`) even if interrupted mid-pull or
  mid-step.
- **Exit Code Propagation:** `ContainerExecInspect` is checked after each
  step; the runner halts and exits with the failing step's exit code unless
  `continue_on_error: true`.

## Cross-Compilation Targets

- `linux/amd64` (default): `go build -o /tmp/ci-runner ./cmd/runner`
- `linux/arm64`: `GOARCH=arm64 go build -o /tmp/ci-runner-arm64 ./cmd/runner`

## Example Pipeline

See `pipeline.yaml` for a working example. Place your pipeline definition at
`pipeline.yaml` (or pass `--file`) and run:

```bash
/tmp/ci-runner --workdir $(pwd)
```