// Package scenario implements the resilience-test scenarios run by restest
// against the user's own local java-api/golang-api services: credential
// stuffing (lockout validation), login-flood (rate limiting + availability
// under load), and slow-body (anti-slowloris timeout validation).
//
// Scenarios are registered in a simple name -> Scenario registry so new
// ones can be added without touching the CLI wiring in cmd/restest.
package scenario

import (
	"context"
	"fmt"
	"io"
	"time"

	"restest/internal/client"
	"restest/internal/report"
)

// RunContext carries everything a scenario needs to execute against one
// target and record its results into the shared report Aggregator.
type RunContext struct {
	TargetName  string // e.g. "java" or "go", used to key report rows
	BaseURL     string
	Client      *client.Client
	Agg         *report.Aggregator
	RPS         float64
	Concurrency int
	Duration    time.Duration
	Out         io.Writer
}

// Scenario is a named resilience test that can be run against a target.
type Scenario interface {
	Name() string
	Describe() string
	Run(ctx context.Context, rc RunContext) error
}

var registry = map[string]Scenario{}

// Register adds a scenario to the global registry. Called from init()
// in each scenario's file.
func Register(s Scenario) {
	registry[s.Name()] = s
}

// Get looks up a scenario by name.
func Get(name string) (Scenario, bool) {
	s, ok := registry[name]
	return s, ok
}

// Names returns all registered scenario names, for --help and validation.
func Names() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	return names
}

// ValidateName returns an error if name is not a registered scenario.
func ValidateName(name string) error {
	if _, ok := registry[name]; !ok {
		return fmt.Errorf("unknown scenario %q (available: %v)", name, Names())
	}
	return nil
}
