package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"restest/internal/client"
)

func TestAggregator_BasicCounts(t *testing.T) {
	agg := NewAggregator("test-scenario", []string{"java", "go"})

	agg.AddRequest(client.Result{Target: "java", StatusCode: 200, Latency: 10 * time.Millisecond})
	agg.AddRequest(client.Result{Target: "java", StatusCode: 200, Latency: 20 * time.Millisecond})
	agg.AddRequest(client.Result{Target: "java", StatusCode: 429, Latency: 5 * time.Millisecond})
	agg.AddRequest(client.Result{Target: "java", Err: errors.New("boom"), Latency: 1 * time.Millisecond})

	agg.AddRequest(client.Result{Target: "go", StatusCode: 200, Latency: 15 * time.Millisecond})

	rep := agg.Finalize()

	java := rep.Targets["java"]
	if java.Requests != 4 {
		t.Errorf("java.Requests = %d, want 4", java.Requests)
	}
	if java.Successes != 2 {
		t.Errorf("java.Successes = %d, want 2", java.Successes)
	}
	if java.Errors != 1 {
		t.Errorf("java.Errors = %d, want 1", java.Errors)
	}
	if java.FirstDefenseAt != 3 {
		t.Errorf("java.FirstDefenseAt = %d, want 3", java.FirstDefenseAt)
	}
	if java.FirstDefenseStatus != 429 {
		t.Errorf("java.FirstDefenseStatus = %d, want 429", java.FirstDefenseStatus)
	}
	wantErrRate := 1.0 / 4.0
	if java.ErrorRate != wantErrRate {
		t.Errorf("java.ErrorRate = %v, want %v", java.ErrorRate, wantErrRate)
	}

	goStats := rep.Targets["go"]
	if goStats.FirstDefenseAt != 0 {
		t.Errorf("go.FirstDefenseAt = %d, want 0 (never)", goStats.FirstDefenseAt)
	}
}

func TestAggregator_HealthStayedUp(t *testing.T) {
	agg := NewAggregator("s", []string{"java"})
	agg.AddHealthCheck(client.Result{Target: "java", StatusCode: http.StatusOK})
	agg.AddHealthCheck(client.Result{Target: "java", StatusCode: http.StatusOK})
	rep := agg.Finalize()
	if !rep.Targets["java"].HealthStayedUp {
		t.Error("expected HealthStayedUp = true when all health checks succeed")
	}
}

func TestAggregator_HealthDegraded(t *testing.T) {
	agg := NewAggregator("s", []string{"java"})
	agg.AddHealthCheck(client.Result{Target: "java", StatusCode: http.StatusOK})
	agg.AddHealthCheck(client.Result{Target: "java", StatusCode: http.StatusServiceUnavailable})
	rep := agg.Finalize()
	if rep.Targets["java"].HealthStayedUp {
		t.Error("expected HealthStayedUp = false when a health check fails")
	}
	if rep.Targets["java"].HealthFailures != 1 {
		t.Errorf("HealthFailures = %d, want 1", rep.Targets["java"].HealthFailures)
	}
}

func TestPercentiles(t *testing.T) {
	samples := make([]float64, 0, 100)
	for i := 1; i <= 100; i++ {
		samples = append(samples, float64(i))
	}
	p50, p95, p99 := percentiles(samples)
	if p50 < 49 || p50 > 52 {
		t.Errorf("p50 = %v, want ~50", p50)
	}
	if p95 < 94 || p95 > 97 {
		t.Errorf("p95 = %v, want ~95", p95)
	}
	if p99 < 98 || p99 > 100 {
		t.Errorf("p99 = %v, want ~99", p99)
	}
}

func TestPercentiles_Empty(t *testing.T) {
	p50, p95, p99 := percentiles(nil)
	if p50 != 0 || p95 != 0 || p99 != 0 {
		t.Errorf("expected zeros for empty input, got %v %v %v", p50, p95, p99)
	}
}

func TestReport_WriteJSON(t *testing.T) {
	agg := NewAggregator("s", []string{"java"})
	agg.AddRequest(client.Result{Target: "java", StatusCode: 200, Latency: 10 * time.Millisecond})
	rep := agg.Finalize()

	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := rep.WriteJSON(path); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading written report: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decoding written report: %v", err)
	}
	if decoded.Scenario != "s" {
		t.Errorf("decoded.Scenario = %q, want %q", decoded.Scenario, "s")
	}
	if decoded.Targets["java"].Requests != 1 {
		t.Errorf("decoded java.Requests = %d, want 1", decoded.Targets["java"].Requests)
	}
}

func TestReport_WriteTable(t *testing.T) {
	agg := NewAggregator("s", []string{"java", "go"})
	agg.AddRequest(client.Result{Target: "java", StatusCode: 200, Latency: 10 * time.Millisecond})
	agg.AddRequest(client.Result{Target: "go", StatusCode: 429, Latency: 5 * time.Millisecond})
	rep := agg.Finalize()

	var buf bytes.Buffer
	rep.WriteTable(&buf)
	out := buf.String()
	if out == "" {
		t.Fatal("expected non-empty table output")
	}
	if !strings.Contains(out, "java") || !strings.Contains(out, "go") {
		t.Errorf("expected table to mention both targets, got:\n%s", out)
	}
}
