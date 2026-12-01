package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"restest/internal/ui"
	"strings"
	"sync"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&slowBody{})
}

// slowBody opens a small, fixed number of concurrent connections and writes
// their request bodies at a deliberately slow byte rate, to confirm the
// server's anti-slowloris read timeouts actually trigger. It deliberately
// does NOT scale up connection count or run unboundedly — the goal is to
// observe a timeout, not to exhaust a real server's resources.
type slowBody struct{}

func (s *slowBody) Name() string { return "slow-body" }

func (s *slowBody) Describe() string {
	return "writes a few request bodies at a slow, fixed byte rate to confirm server-side read timeouts (anti-slowloris) trigger"
}

// slowConnections is intentionally small and fixed, per the scenario's
// safety goal: validate timeouts, not perform a connection flood.
const slowConnections = 3

// byteInterval paces how often a single byte of the body is written.
const byteInterval = 200 * time.Millisecond

// maxSlowBodyDuration caps the scenario's wall-clock time regardless of the
// requested --duration, so a misconfigured long duration can't turn this
// into a sustained resource hog against the target.
const maxSlowBodyDuration = 20 * time.Second

func (s *slowBody) Run(ctx context.Context, rc RunContext) error {
	duration := rc.Duration
	if duration > maxSlowBodyDuration {
		duration = maxSlowBodyDuration
	}
	slowCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()

	base := strings.TrimRight(rc.BaseURL, "/")
	url := base + "/api/v1/auth/register"

	// A legitimate-looking JSON body, just written one byte at a time.
	payload, _ := json.Marshal(map[string]string{
		"email":    "restest-slowbody@example.test",
		"password": "SlowBodyTestPass123!",
	})

	var wg sync.WaitGroup
	var outMu sync.Mutex // rc.Out may be shared across targets' goroutines; serialize writes to it
	for i := 0; i < slowConnections; i++ {
		wg.Add(1)
		go func(conn int) {
			defer wg.Done()
			writer := func(wctx context.Context, w io.Writer) error {
				for _, b := range payload {
					select {
					case <-wctx.Done():
						return wctx.Err()
					default:
					}
					if _, err := w.Write([]byte{b}); err != nil {
						return err
					}
					timer := time.NewTimer(byteInterval)
					select {
					case <-timer.C:
					case <-wctx.Done():
						timer.Stop()
						return wctx.Err()
					}
				}
				return nil
			}
			res := rc.Client.Do(slowCtx, client.Request{
				Target:     rc.TargetName,
				Method:     http.MethodPost,
				URL:        url,
				BodyWriter: writer,
				Headers:    map[string]string{"Content-Type": "application/json"},
			})
			rc.Agg.AddRequest(res)
			status, level := "no response (likely a read timeout on the server side, as expected)", ui.OK
			if res.Err == nil {
				status, level = fmt.Sprintf("HTTP %d", res.StatusCode), ui.Info
			}
			outMu.Lock()
			ui.Logf(rc.Out, level, rc.TargetName, "slow-body: connection #%d finished: %s (after %s)", conn, status, res.Latency.Round(time.Millisecond))
			outMu.Unlock()
		}(i)
	}
	wg.Wait()
	return nil
}
