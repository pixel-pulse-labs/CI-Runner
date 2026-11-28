# ci-runner

Lightweight, production-grade CI/CD runner in Go that parses YAML pipeline definitions and executes steps inside isolated, ephemeral Docker containers.

## Features

- **YAML pipeline definitions** — declarative `pipeline.yaml` with steps, env vars, secrets, timeouts, and `continue_on_error`
- **Isolated execution** — each step runs in its own Docker container with a hardened `HostConfig`
- **Secret masking** — thread-safe, line-buffered `io.Writer` that masks secrets (and their base64 forms) as `***`, safe against split-chunk leaks
- **Guaranteed cleanup** — containers are force-removed even on `SIGINT`/`SIGTERM` or mid-pull interruption
- **Exit code propagation** — pipeline exits with the failing step's exit code unless `continue_on_error: true`
- **Path traversal protection** — `--workdir` is resolved with `filepath.Abs` + `filepath.EvalSymlinks` before bind-mounting
- **Resource bounds** — 1 MiB pipeline file cap, `no-new-privileges:true`, `PidsLimit: 512`

## Quick Start

```bash
# Build
go build -o /tmp/ci-runner ./cmd/runner

# Run a pipeline
/tmp/ci-runner --file pipeline.yaml --workdir $(pwd)

# Print version
/tmp/ci-runner --version
```

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--file` | `pipeline.yaml` | Path to pipeline YAML file |
| `--workdir` | `.` | Working directory bind-mounted as `/workspace` |
| `--timeout` | `15m` | Pipeline-level timeout |
| `--version` | — | Print version and exit |

## Pipeline Schema (`pipeline.yaml`)

```yaml
name: My Pipeline
image: ubuntu:24.04
env:
  - FOO=bar
secrets:
  - GITHUB_TOKEN
  - API_KEY
steps:
  - name: Initialize
    run: echo "Starting..." && pwd
  - name: Build
    run: ./build.sh
    timeout: 5m
    continue_on_error: false
    env:
      - BUILD_MODE=release
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Pipeline display name |
| `image` | string | Yes | Base Docker image |
| `env` | `[]string` | No | Global `KEY=value` environment variables |
| `secrets` | `[]string` | No | Env var names whose values are masked as `***` |
| `steps` | `[]Step` | Yes | Ordered list of steps |

| Step Field | Type | Required | Default | Description |
|------------|------|----------|---------|-------------|
| `name` | string | Yes | — | Step display name |
| `run` | string | Yes | — | Shell script executed via `sh -e -c` |
| `env` | `[]string` | No | — | Step-level `KEY=value` overrides |
| `continue_on_error` | bool | No | `false` | Continue to next step on failure |
| `timeout` | duration | No | — | Step timeout (e.g., `5m`, `10s`) |

## Project Layout

```
ci-runner/
├── AGENTS.md                # Architecture, build commands, security invariants
├── cmd/runner/main.go       # CLI entrypoint & signal handling
├── internal/config/pipeline.go   # YAML schema, size-bounded loader, validation
├── internal/engine/docker.go     # Docker client, hardened lifecycle, step executor
├── internal/logger/masker.go     # Thread-safe secret-masking io.Writer
├── internal/logger/masker_test.go # Unit tests for split-chunk masking
├── pipeline.yaml           # Working example pipeline
├── .gitignore              # Ignored artifacts
└── go.mod / go.sum         # Module definition
```

## Build / Vet / Test

```bash
# Initialize / tidy Go modules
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

## Security Invariants (CodeQL / CWE Hardened)

| CWE | Protection |
|-----|-----------|
| **CWE-22** Path Traversal | `--workdir` resolved via `filepath.Abs` + `filepath.EvalSymlinks` before bind-mount |
| **CWE-532** Chunk-Safe Secret Masking | `io.Writer` buffers partial lines up to `\n` with 64 KiB max-line flush cap; secrets sorted by descending length; empty values ignored |
| **CWE-400 / CWE-770** Resource & Input Bounds | Pipeline reads capped at 1 MiB via `io.LimitReader`; `Privileged: false`; `SecurityOpt: ["no-new-privileges:true"]`; `PidsLimit: 512` |
| **Guaranteed Cleanup** | `signal.NotifyContext` (`SIGINT`, `SIGTERM`) + `defer`; containers force-removed via `ContainerRemove{Force: true}` |
| **Exit Code Propagation** | `ContainerExecInspect` checked after each step; exits with failing step's code unless `continue_on_error: true` |

## License

MIT