// Package report aggregates scenario results (latency, error rate, when
// defenses first kicked in, health status) into a comparison between
// targets, and renders it as a human-readable table and as report.json.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"restest/internal/ui"
	"sort"
	"strconv"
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

	fmt.Fprintf(w, "%s %s\n", ui.Bold("Scenario:"), r.Scenario)
	fmt.Fprintf(w, "%s %s\n\n", ui.Bold("Duration:"), r.Duration.Round(time.Millisecond))

	// Align into a buffer first: ANSI codes would throw off tabwriter's
	// column widths, so colors are applied to the finished lines.
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 2, 2, ' ', 0)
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
	row("responses", func(s *TargetStats) string { return statusSummary(s.StatusCounts) })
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
	w.Write(colorTable(buf.Bytes()))
}

// statusSummary renders status counts as "201x3 401x5 429x12", sorted by
// code. Status 0 (no response: timeout, reset) is shown as "err".
func statusSummary(counts map[string]int) string {
	codes := make([]string, 0, len(counts))
	for c := range counts {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		label := c
		if c == "0" {
			label = "err"
		}
		parts = append(parts, fmt.Sprintf("%sx%d", label, counts[c]))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

var (
	statusCell = regexp.MustCompile(`\b(\d{3}|err)x\d+\b`)
	passCell   = regexp.MustCompile(`\bPASS\b`)
	failCell   = regexp.MustCompile(`\bFAIL\b`)
	yesCell    = regexp.MustCompile(`\byes\b`)
	noCell     = regexp.MustCompile(`\bNO\b`)
)

// colorTable bolds the header row and paints PASS/FAIL cells and the
// "stayed healthy" verdicts. A no-op when color is off.
func colorTable(table []byte) []byte {
	if !ui.Enabled() {
		return table
	}
	lines := strings.SplitAfter(string(table), "\n")
	for i, line := range lines {
		switch {
		case i == 0:
			lines[i] = ui.Bold(strings.TrimSuffix(line, "\n")) + "\n"
		case strings.HasPrefix(line, "responses"):
			lines[i] = statusCell.ReplaceAllStringFunc(line, func(s string) string {
				code, _ := strconv.Atoi(s[:3]) // "err" -> 0, painted gray
				return ui.Status(code, s)
			})
		case strings.HasPrefix(line, "first defense"):
			lines[i] = ui.ColorStatuses(line)
		case strings.HasPrefix(line, "stayed healthy"):
			line = yesCell.ReplaceAllStringFunc(line, func(s string) string { return ui.Paint(ui.OK, s) })
			lines[i] = noCell.ReplaceAllStringFunc(line, func(s string) string { return ui.Paint(ui.Crit, s) })
		default:
			line = passCell.ReplaceAllStringFunc(line, func(s string) string { return ui.Paint(ui.OK, s) })
			lines[i] = failCell.ReplaceAllStringFunc(line, func(s string) string { return ui.Paint(ui.Find, s) })
		}
	}
	return []byte(strings.Join(lines, ""))
}
