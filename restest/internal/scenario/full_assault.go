package scenario

import (
	"context"
	"restest/internal/ui"
	"sync"

	"restest/internal/client"
)

func init() {
	Register(&fullAssault{})
}

// fullAssault runs every other scenario concurrently against the same
// target for the full configured duration: sustained login/product load,
// credential stuffing, a slow-body connection, SQL-injection probing, an
// IDOR probe, and JWT tampering all at once. It is the "everything, all at
// the same time" test — the most it can realistically throw at a single
// local service in one run — while remaining bound by the same
// loopback-only guardrail as every other scenario (see internal/config).
type fullAssault struct{}

func (s *fullAssault) Name() string { return "full-assault" }

func (s *fullAssault) Describe() string {
	return "runs login-flood, credential-stuffing, register-flood, slow-body, sql-injection, idor-probe and jwt-tamper concurrently against the same target — the heaviest single-command test this tool can run"
}

func (s *fullAssault) Run(ctx context.Context, rc RunContext) error {
	sub := []Scenario{
		&loginFlood{},
		&credentialStuffing{},
		&registerFlood{},
		&slowBody{},
		&sqlInjection{},
		&idorProbe{},
		&jwtTamper{},
	}

	ui.Logf(rc.Out, ui.Load, rc.TargetName, "full-assault: launching %d scenarios concurrently for %s", len(sub), rc.Duration)

	var wg sync.WaitGroup
	for _, sc := range sub {
		wg.Add(1)
		go func(sc Scenario) {
			defer wg.Done()
			// Each sub-scenario gets its own HTTP client so their concurrency/RPS
			// settings don't interfere with each other, but they all share the
			// same Aggregator so the final report reflects combined load.
			subClient := client.New(client.Options{
				Timeout:     rc.Client.Timeout(),
				Concurrency: rc.Concurrency,
				RPS:         rc.RPS,
			})
			subRC := rc
			subRC.Client = subClient
			if err := sc.Run(ctx, subRC); err != nil {
				ui.Logf(rc.Out, ui.Error, rc.TargetName, "full-assault: sub-scenario %s error: %v", sc.Name(), err)
			}
		}(sc)
	}
	wg.Wait()

	ui.Logf(rc.Out, ui.Info, rc.TargetName, "full-assault: all sub-scenarios finished")
	return nil
}
