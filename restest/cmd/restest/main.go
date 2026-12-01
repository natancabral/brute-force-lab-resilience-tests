// restest is a local, authorized resilience/security test client for the
// user's own java-api and golang-api services (both running on localhost in
// this repository). It validates that the defenses described in
// docs-and-reports/CONTRACT.md — account lockout, rate limiting with 429/Retry-After,
// and anti-slowloris HTTP timeouts — actually work, and produces a
// side-by-side comparison report between the two implementations.
//
// It is a resilience-testing tool for services you run and own, not an
// offensive tool: by default it refuses to target anything other than
// loopback/localhost/private-use hosts (see --allow-remote).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"restest/internal/ui"
	"sync"
	"syscall"

	"restest/internal/client"
	"restest/internal/config"
	"restest/internal/report"
	"restest/internal/scenario"
)

func main() {
	ui.Init(os.Stdout)
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		ui.Logf(os.Stderr, ui.Error, "", "%v", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr *os.File) error {
	fs := flag.NewFlagSet("restest", flag.ContinueOnError)
	fs.SetOutput(stderr)

	javaURL := fs.String("java", config.DefaultJavaURL, "base URL of the java-api target")
	goURL := fs.String("go", config.DefaultGoURL, "base URL of the golang-api target")
	csharpURL := fs.String("csharp", config.DefaultCsharpURL, "base URL of the csharp-api target")
	pythonURL := fs.String("python", config.DefaultPythonURL, "base URL of the python-api target")
	rustURL := fs.String("rust", config.DefaultRustURL, "base URL of the rust-api target")
	scenarioName := fs.String("scenario", "login-flood", fmt.Sprintf("scenario to run (%v)", scenario.Names()))
	rps := fs.Float64("rps", config.DefaultRPS, "target requests per second per target (client-side pacing)")
	concurrency := fs.Int("concurrency", config.DefaultConcurrency, "max concurrent in-flight requests per target")
	duration := fs.Duration("duration", config.DefaultDuration, "how long to run the scenario")
	reportPath := fs.String("report", config.DefaultReportPath, "path to write report.json")
	timeout := fs.Duration("timeout", config.DefaultTimeout, "per-request HTTP timeout")
	allowRemote := fs.Bool("allow-remote", false, "allow targets that are not loopback/localhost/private-use (DANGEROUS: only use against hosts you own and are authorized to test)")
	skipJava := fs.Bool("no-java", false, "skip the java target")
	skipGo := fs.Bool("no-go", false, "skip the go target")
	skipCsharp := fs.Bool("no-csharp", false, "skip the csharp target")
	skipPython := fs.Bool("no-python", false, "skip the python target")
	skipRust := fs.Bool("no-rust", false, "skip the rust target")

	fs.Usage = func() {
		fmt.Fprintf(stderr, `restest — local resilience/security test client for java-api, golang-api, csharp-api, python-api and rust-api

This tool is for testing YOUR OWN local services (it defaults to
localhost:8881-8885) to confirm that lockout, rate limiting, and
anti-slowloris timeouts work as specified in docs-and-reports/CONTRACT.md. It
refuses non-local targets unless you pass --allow-remote.

Usage:
  restest --scenario <name> [flags]

Flags:
`)
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExample:\n  restest --scenario full-assault --rps 80 --duration 30s --report out/report.json\n")
	}

	if err := fs.Parse(args); err != nil {
		return err
	}

	var targets []config.Target
	if !*skipJava {
		targets = append(targets, config.Target{Name: "java", BaseURL: *javaURL})
	}
	if !*skipGo {
		targets = append(targets, config.Target{Name: "go", BaseURL: *goURL})
	}
	if !*skipCsharp {
		targets = append(targets, config.Target{Name: "csharp", BaseURL: *csharpURL})
	}
	if !*skipPython {
		targets = append(targets, config.Target{Name: "python", BaseURL: *pythonURL})
	}
	if !*skipRust {
		targets = append(targets, config.Target{Name: "rust", BaseURL: *rustURL})
	}

	cfg := &config.Config{
		Targets:     targets,
		Scenario:    *scenarioName,
		RPS:         *rps,
		Concurrency: *concurrency,
		Duration:    *duration,
		ReportPath:  *reportPath,
		Timeout:     *timeout,
		AllowRemote: *allowRemote,
	}

	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := scenario.ValidateName(cfg.Scenario); err != nil {
		return err
	}
	sc, _ := scenario.Get(cfg.Scenario)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	targetNames := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		targetNames = append(targetNames, t.Name)
	}
	agg := report.NewAggregator(cfg.Scenario, targetNames)

	ui.Logf(stdout, ui.Load, "", "restest: scenario=%s rps=%v concurrency=%d duration=%s targets=%v",
		cfg.Scenario, cfg.RPS, cfg.Concurrency, cfg.Duration, targetNames)

	var wg sync.WaitGroup
	for _, t := range cfg.Targets {
		wg.Add(1)
		go func(t config.Target) {
			defer wg.Done()
			httpClient := client.New(client.Options{
				Timeout:     cfg.Timeout,
				Concurrency: cfg.Concurrency,
				RPS:         cfg.RPS,
			})
			rc := scenario.RunContext{
				TargetName:  t.Name,
				BaseURL:     t.BaseURL,
				Client:      httpClient,
				Agg:         agg,
				RPS:         cfg.RPS,
				Concurrency: cfg.Concurrency,
				Duration:    cfg.Duration,
				Out:         stdout,
			}
			if err := sc.Run(ctx, rc); err != nil {
				ui.Logf(stderr, ui.Error, t.Name, "scenario error: %v", err)
			}
		}(t)
	}
	wg.Wait()

	rep := agg.Finalize()
	rep.WriteTable(stdout)

	if err := rep.WriteJSON(cfg.ReportPath); err != nil {
		return fmt.Errorf("writing report: %w", err)
	}
	fmt.Fprintln(stdout)
	ui.Logf(stdout, ui.Info, "", "report written to %s", cfg.ReportPath)

	if n := rep.FailedChecks(); n > 0 {
		return fmt.Errorf("%d contract check(s) failed", n)
	}
	return nil
}
