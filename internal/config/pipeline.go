package config

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration to support YAML unmarshalling of
// duration strings such as "5m", "10s", "1h30m".
type Duration struct {
	time.Duration
}

// UnmarshalYAML decodes a YAML scalar duration string into a Duration.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = dur
	return nil
}

// Pipeline represents the top-level YAML pipeline definition.
type Pipeline struct {
	Name   string   `yaml:"name"`
	Image  string   `yaml:"image"`
	Env    []string `yaml:"env"`
	Secrets []string `yaml:"secrets"`
	Steps  []Step   `yaml:"steps"`
}

// Step represents a single pipeline step.
type Step struct {
	Name            string     `yaml:"name"`
	Run             string     `yaml:"run"`
	Env             []string   `yaml:"env"`
	ContinueOnError bool       `yaml:"continue_on_error"`
	Timeout         *Duration  `yaml:"timeout"`
}

// LoadPipeline reads and decodes a pipeline YAML file, capping reads at
// 1 MiB to prevent unbounded memory consumption (CWE-400 / CWE-770).
func LoadPipeline(path string) (*Pipeline, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening pipeline file: %w", err)
	}
	defer f.Close()

	limited := io.LimitReader(f, 1024*1024)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("reading pipeline file: %w", err)
	}

	var p Pipeline
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parsing pipeline YAML: %w", err)
	}
	return &p, nil
}

// Validate checks that the pipeline contains the minimum required fields.
func (p *Pipeline) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("pipeline 'name' is required")
	}
	if p.Image == "" {
		return fmt.Errorf("pipeline 'image' is required")
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("pipeline must define at least one step")
	}
	for i, step := range p.Steps {
		if step.Name == "" {
			return fmt.Errorf("step %d: 'name' is required", i)
		}
		if step.Run == "" {
			return fmt.Errorf("step %d (%q): 'run' is required", i, step.Name)
		}
	}
	return nil
}

// MergeEnv returns the effective environment for a step: pipeline-level
// vars overridden by step-level vars (same key wins).
func (p *Pipeline) MergeEnv(stepEnv []string) []string {
	envMap := make(map[string]string)
	for _, e := range p.Env {
		if k, v, ok := splitEnv(e); ok {
			envMap[k] = v
		}
	}
	for _, e := range stepEnv {
		if k, v, ok := splitEnv(e); ok {
			envMap[k] = v
		}
	}
	var result []string
	for k, v := range envMap {
		result = append(result, k+"="+v)
	}
	return result
}

func splitEnv(s string) (string, string, bool) {
	idx := strings.IndexByte(s, '=')
	if idx < 0 {
		return s, "", false
	}
	return s[:idx], s[idx+1:], true
}