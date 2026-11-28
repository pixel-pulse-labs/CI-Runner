package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"ci-runner/internal/config"
	"ci-runner/internal/engine"
)

var version = "dev"

func main() {
	file := flag.String("file", "pipeline.yaml", "Path to pipeline YAML file")
	workdir := flag.String("workdir", ".", "Working directory to bind-mount as /workspace")
	timeout := flag.Duration("timeout", 15*time.Minute, "Pipeline timeout duration")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("ci-runner version %s\n", version)
		os.Exit(0)
	}

	// --- CWE-22: Path Traversal Protection ---
	// Resolve and validate --workdir using filepath.Abs and filepath.EvalSymlinks
	// before bind-mounting it into the container.
	absWorkdir, err := filepath.Abs(*workdir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: resolving workdir path: %v\n", err)
		os.Exit(1)
	}
	evalWorkdir, err := filepath.EvalSymlinks(absWorkdir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: evaluating workdir symlinks: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stat(evalWorkdir); err != nil {
		fmt.Fprintf(os.Stderr, "error: workdir does not exist: %v\n", err)
		os.Exit(1)
	}

	// Load and validate the pipeline definition (1 MiB cap via io.LimitReader).
	pipeline, err := config.LoadPipeline(*file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: loading pipeline: %v\n", err)
		os.Exit(1)
	}
	if err := pipeline.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: validating pipeline: %v\n", err)
		os.Exit(1)
	}

	// Build a cancellable context: signals + pipeline timeout.
	sigCtx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(sigCtx, *timeout)
	defer cancel()

	// Execute the pipeline. Container cleanup is guaranteed by engine.Run
	// via defer + background cleanup context.
	if err := engine.Run(ctx, pipeline, evalWorkdir); err != nil {
		// Check if the error is an exit-code propagation from a failed step.
		if exitErr, ok := err.(*stepExitError); ok {
			os.Exit(exitErr.code)
		}
		fmt.Fprintf(os.Stderr, "error: pipeline failed: %v\n", err)
		os.Exit(1)
	}
}

// stepExitError wraps a step's non-zero exit code for propagation.
type stepExitError struct {
	code int
}

func (e *stepExitError) Error() string {
	return fmt.Sprintf("step exited with code %d", e.code)
}