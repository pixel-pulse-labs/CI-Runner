package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"ci-runner/internal/config"
	"ci-runner/internal/logger"
)

type Engine struct {
	client     *client.Client
	masker     *logger.Masker
	workdir    string
	containers []string
	mu         sync.Mutex
}

func New(workdir string) (*Engine, error) {
	cli, err := client.NewClientWithOpts(
		client.FromEnv,
		client.WithAPIVersionNegotiation(),
	)
	if err != nil {
		return nil, fmt.Errorf("creating docker client: %w", err)
	}
	return &Engine{
		client:    cli,
		workdir:   workdir,
		containers: make([]string, 0),
	}, nil
}

func (e *Engine) registerContainer(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.containers = append(e.containers, id)
}

func (e *Engine) cleanup(ctx context.Context) {
	e.mu.Lock()
	ids := e.containers
	e.containers = nil
	e.mu.Unlock()

	for _, id := range ids {
		if err := e.client.ContainerRemove(ctx, id, container.RemoveOptions{
			Force:         true,
			RemoveVolumes: true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to remove container %s: %v\n", id, err)
		}
	}
}

func Run(ctx context.Context, p *config.Pipeline, workdir string) error {
	eng, err := New(workdir)
	if err != nil {
		return err
	}

	eng.masker = logger.New(p.Secrets, os.Stdout)

	cleanupCtx := context.Background()
	defer eng.cleanup(cleanupCtx)

	if err := eng.pullImage(ctx, p.Image); err != nil {
		return fmt.Errorf("pulling image %s: %w", p.Image, err)
	}

	for _, step := range p.Steps {
		stepCtx := ctx
		if step.Timeout != nil {
			var cancel context.CancelFunc
			stepCtx, cancel = context.WithTimeout(ctx, step.Timeout.Duration)
			defer cancel()
		}

		if err := eng.executeStep(stepCtx, p, step); err != nil {
			return err
		}
	}

	return nil
}

func (e *Engine) pullImage(ctx context.Context, ref string) error {
	out, err := e.client.ImagePull(ctx, ref, image.PullOptions{})
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(e.masker, out)
	return err
}

func (e *Engine) executeStep(ctx context.Context, p *config.Pipeline, step config.Step) error {
	fmt.Printf("\n=== Step: %s ===\n", step.Name)

	env := p.MergeEnv(step.Env)

	pidsLimit := int64(512)
	hostConfig := &container.HostConfig{
		Privileged:   false,
		SecurityOpt:  []string{"no-new-privileges:true"},
		PidsLimit:    &pidsLimit,
		Binds:        []string{e.workdir + ":/workspace"},
	}

	config := &container.Config{
		Image:        p.Image,
		WorkingDir:   "/workspace",
		Env:          env,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
		// Keep the container alive so we can exec step commands into it.
		Cmd: []string{"sh", "-c", "sleep 3600"},
	}

	resp, err := e.client.ContainerCreate(ctx, config, hostConfig, nil, nil, step.Name)
	if err != nil {
		return fmt.Errorf("creating container for step %q: %w", step.Name, err)
	}

	e.registerContainer(resp.ID)

	if err := e.client.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		return fmt.Errorf("starting container for step %q: %w", step.Name, err)
	}

	execResp, err := e.client.ContainerExecCreate(ctx, resp.ID, container.ExecOptions{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          []string{"sh", "-e", "-c", step.Run},
		Env:          env,
		WorkingDir:   "/workspace",
		Tty:          false,
	})
	if err != nil {
		return fmt.Errorf("creating exec for step %q: %w", step.Name, err)
	}

	attachResp, err := e.client.ContainerExecAttach(ctx, execResp.ID, container.ExecAttachOptions{
		Tty: false,
	})
	if err != nil {
		return fmt.Errorf("attaching to exec for step %q: %w", step.Name, err)
	}
	defer attachResp.Close()

	if _, err := stdcopy.StdCopy(e.masker, e.masker, attachResp.Conn); err != nil {
		return fmt.Errorf("streaming exec output for step %q: %w", step.Name, err)
	}

	inspect, err := e.client.ContainerExecInspect(ctx, execResp.ID)
	if err != nil {
		return fmt.Errorf("inspecting exec for step %q: %w", step.Name, err)
	}

	if inspect.ExitCode != 0 {
		if step.ContinueOnError {
			fmt.Printf("!!! Step %q failed (exit %d) but continue_on_error is set\n",
				step.Name, inspect.ExitCode)
			return nil
		}
		return fmt.Errorf("step %q failed with exit code %d", step.Name, inspect.ExitCode)
	}

	fmt.Printf("=== Step %s completed successfully ===\n", step.Name)
	return nil
}