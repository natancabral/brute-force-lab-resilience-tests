// Package report aggregates scenario results (latency, error rate, when
// defenses first kicked in, health status) into a comparison between
// targets, and renders it as a human-readable table and as report.json.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"restest/internal/client"
)

// TargetStats holds the aggregated metrics for one target.
type TargetStats struct {
	Target             string         `json:"target"`
	Requests           int            `json:"requests"`
	Successes          int            `json:"successes"`
	Errors             int            `json:"errors"` // transport-level errors (no response)
	StatusCounts       map[string]int `json:"statusCounts"`
	ErrorRate          float64        `json:"errorRate"`
	P50Ms              float64        `json:"p50Ms"`
	P95Ms              float64        `json:"p95Ms"`
	P99Ms              float64        `json:"p99Ms"`
	FirstDefenseAt     int            `json:"firstDefenseAt"` // request index (1-based); 0 = never observed
	FirstDefenseStatus int            `json:"firstDefenseStatus,omitempty"`
	HealthChecks       int            `json:"healthChecks"`
	HealthFailures     int            `json:"healthFailures"`
	HealthStayedUp     bool           `json:"healthStayedUp"`
	// Checks holds pass/fail assertions from scenarios that verify the
	// contract (e.g. "contract") rather than measure load.
	Checks []Check `json:"checks,omitempty"`

	latenciesMs []float64
}

// Check is one named contract assertion against a target.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// Report is the full result of running a scenario against one or more
// targets.
type Report struct {
	Scenario  string                  `json:"scenario"`
	StartedAt time.Time               `json:"startedAt"`
	Duration  time.Duration           `json:"durationNs"`
	Targets   map[string]*TargetStats `json:"targets"`
}

// Aggregator collects results concurrently from worker goroutines (the
// client's Run callback) and from the health-check goroutine, then produces
// a finalized Report.
type Aggregator struct {
	mu        sync.Mutex
	scenario  string
	startedAt time.Time
	stats     map[string]*TargetStats
	seq       map[string]int
}

// NewAggregator creates an Aggregator for the given scenario and target
// names.
func NewAggregator(scenario string, targets []string) *Aggregator {
	stats := make(map[string]*TargetStats, len(targets))
	seq := make(map[string]int, len(targets))
	for _, t := range targets {
		stats[t] = &TargetStats{
			Target:       t,
			StatusCounts: map[string]int{},
		}
		seq[t] = 0
	}
	return &Aggregator{
		scenario:  scenario,
		startedAt: time.Now(),
		stats:     stats,
		seq:       seq,
	}
}

// AddRequest records the result of one load-generating request (login,
// product fetch, etc.) against the target named in res.Target.
func (a *Aggregator) AddRequest(res client.Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.statForLocked(res.Target)
	a.seq[res.Target]++
	idx := a.seq[res.Target]

	s.Requests++
	if res.Err != nil {
		s.Errors++
	} else {
		s.StatusCounts[fmt.Sprintf("%d", res.StatusCode)]++
		if res.Succeeded() {
			s.Successes++
		}
		if res.Defended() && s.FirstDefenseAt == 0 {
			s.FirstDefenseAt = idx
			s.FirstDefenseStatus = res.StatusCode
		}
	}
	s.latenciesMs = append(s.latenciesMs, float64(res.Latency.Microseconds())/1000.0)
}

// AddHealthCheck records the result of a /health poll against the target
// named in res.Target. A health check "fails" if it errors, times out, or
// returns a non-2xx status (service degraded to unavailable).
func (a *Aggregator) AddHealthCheck(res client.Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.statForLocked(res.Target)
	s.HealthChecks++
	if res.Err != nil || !res.Succeeded() {
		s.HealthFailures++
	}
}

// AddCheck records a pass/fail contract assertion for target.
func (a *Aggregator) AddCheck(target, name string, passed bool, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.statForLocked(target)
	s.Checks = append(s.Checks, Check{Name: name, Passed: passed, Detail: detail})
}

// FailedChecks returns how many contract checks failed across all targets.
func (r *Report) FailedChecks() int {
	n := 0
	for _, s := range r.Targets {
		for _, c := range s.Checks {
			if !c.Passed {
				n++
			}
		}
	}
	return n
}

func (a *Aggregator) statForLocked(target string) *TargetStats {
	s, ok := a.stats[target]
	if !ok {
		s = &TargetStats{Target: target, StatusCounts: map[string]int{}}
		a.stats[target] = s
		a.seq[target] = 0
	}
	return s
}

// Finalize computes derived metrics (percentiles, error rate, health
// verdict) and returns the completed Report. It does not mutate the
// Aggregator's raw samples' meaning, but is not safe to call concurrently
// with AddRequest/AddHealthCheck.
func (a *Aggregator) Finalize() *Report {
	a.mu.Lock()
	defer a.mu.Unlock()

	r := &Report{
		Scenario:  a.scenario,
		StartedAt: a.startedAt,
		Duration:  time.Since(a.startedAt),
		Targets:   make(map[string]*TargetStats, len(a.stats)),
	}
	for name, s := range a.stats {
		p50, p95, p99 := percentiles(s.latenciesMs)
		s.P50Ms, s.P95Ms, s.P99Ms = p50, p95, p99
		if s.Requests > 0 {
			s.ErrorRate = float64(s.Errors) / float64(s.Requests)
		}
		s.HealthStayedUp = s.HealthChecks == 0 || s.HealthFailures == 0
		r.Targets[name] = s
	}
	return r
}

// percentiles returns p50, p95, p99 (in the same unit as the input) using
// nearest-rank on a sorted copy. Returns zeros for an empty input.
func percentiles(samples []float64) (p50, p95, p99 float64) {
	n := len(samples)
	if n == 0 {
		return 0, 0, 0
	}
	sorted := make([]float64, n)
	copy(sorted, samples)
	sort.Float64s(sorted)

	rank := func(p float64) float64 {
		idx := int(p*float64(n-1) + 0.5)
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return sorted[idx]
	}
	return rank(0.50), rank(0.95), rank(0.99)
}

// WriteJSON writes the report as indented JSON to path.
func (r *Report) WriteJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write report %q: %w", path, err)
	}
	return nil
}

// WriteTable renders a human-readable side-by-side comparison table to w.
func (r *Report) WriteTable(w io.Writer) {
	names := make([]string, 0, len(r.Targets))
	for name := range r.Targets {
		names = append(names, name)
	}
	sort.Strings(names)

	fmt.Fprintf(w, "Scenario: %s\n", r.Scenario)
	fmt.Fprintf(w, "Duration: %s\n\n", r.Duration.Round(time.Millisecond))

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "metric\t"+strings.Join(names, "\t"))

	row := func(label string, fn func(*TargetStats) string) {
		cells := make([]string, len(names))
		for i, n := range names {
			cells[i] = fn(r.Targets[n])
		}
		fmt.Fprintln(tw, label+"\t"+strings.Join(cells, "\t"))
	}

	row("requests", func(s *TargetStats) string { return fmt.Sprintf("%d", s.Requests) })
	row("successes", func(s *TargetStats) string { return fmt.Sprintf("%d", s.Successes) })
	row("errors", func(s *TargetStats) string { return fmt.Sprintf("%d", s.Errors) })
	row("error rate", func(s *TargetStats) string { return fmt.Sprintf("%.2f%%", s.ErrorRate*100) })
	row("p50 latency", func(s *TargetStats) string { return fmt.Sprintf("%.1fms", s.P50Ms) })
	row("p95 latency", func(s *TargetStats) string { return fmt.Sprintf("%.1fms", s.P95Ms) })
	row("p99 latency", func(s *TargetStats) string { return fmt.Sprintf("%.1fms", s.P99Ms) })
	row("first defense @", func(s *TargetStats) string {
		if s.FirstDefenseAt == 0 {
			return "never"
		}
		return fmt.Sprintf("#%d (HTTP %d)", s.FirstDefenseAt, s.FirstDefenseStatus)
	})
	row("health checks", func(s *TargetStats) string { return fmt.Sprintf("%d", s.HealthChecks) })
	row("health failures", func(s *TargetStats) string { return fmt.Sprintf("%d", s.HealthFailures) })
	row("stayed healthy", func(s *TargetStats) string {
		if s.HealthStayedUp {
			return "yes"
		}
		return "NO"
	})

	// Contract checks, one row per check name, in first-seen order.
	var checkNames []string
	seen := map[string]bool{}
	for _, n := range names {
		for _, c := range r.Targets[n].Checks {
			if !seen[c.Name] {
				seen[c.Name] = true
				checkNames = append(checkNames, c.Name)
			}
		}
	}
	for _, cn := range checkNames {
		row(cn, func(s *TargetStats) string {
			for _, c := range s.Checks {
				if c.Name == cn {
					if c.Passed {
						return "PASS"
					}
					return "FAIL"
				}
			}
			return "-"
		})
	}

	tw.Flush()
}
