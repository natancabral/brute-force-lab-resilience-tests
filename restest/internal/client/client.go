// Package client provides an HTTP client wrapper for resilience testing:
// a bounded worker pool, client-side token-bucket pacing to a target RPS,
// a per-request timeout, and support for running the same work against
// several named targets so results are directly comparable.
package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Result captures the outcome of a single HTTP request, enough for the
// report package to compute latency percentiles and detect defenses
// kicking in (423/429).
type Result struct {
	Target     string
	StatusCode int // 0 if the request errored before getting a response
	Err        error
	Latency    time.Duration
	RetryAfter string
	At         time.Time
}

// Succeeded reports whether the request completed with a 2xx status.
func (r Result) Succeeded() bool {
	return r.Err == nil && r.StatusCode >= 200 && r.StatusCode < 300
}

// Defended reports whether the server responded with a defense signal
// (423 Locked or 429 Too Many Requests).
func (r Result) Defended() bool {
	return r.StatusCode == http.StatusLocked || r.StatusCode == http.StatusTooManyRequests
}

// Client wraps http.Client with concurrency limiting and RPS pacing.
type Client struct {
	httpClient  *http.Client
	concurrency int
	limiter     *tokenBucket
}

// Options configures a new Client.
type Options struct {
	Timeout     time.Duration
	Concurrency int
	RPS         float64 // 0 disables pacing (best-effort, bounded only by concurrency)
}

// New builds a Client from Options.
func New(opts Options) *Client {
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}
	c := &Client{
		httpClient: &http.Client{
			Timeout: opts.Timeout,
		},
		concurrency: concurrency,
	}
	if opts.RPS > 0 {
		c.limiter = newTokenBucket(opts.RPS, concurrency)
	}
	return c
}

// Request describes a single HTTP request to issue.
type Request struct {
	Target     string // human-readable target name, carried into the Result
	Method     string
	URL        string
	Body       []byte
	Headers    map[string]string
	BodyWriter BodyWriter // optional: for slow-body style writes; overrides Body
}

// BodyWriter streams a request body under caller control (used by the
// slow-body scenario to pace writes). ctx is cancelled when the overall
// request deadline is reached.
type BodyWriter func(ctx context.Context, w io.Writer) error

// Timeout returns the per-request timeout this client was configured with,
// so a caller building a derived Client (e.g. full-assault spinning up one
// sub-client per concurrent scenario) can reuse the same value.
func (c *Client) Timeout() time.Duration {
	return c.httpClient.Timeout
}

// Do issues a single request honoring the client's configured timeout.
// It does not apply RPS pacing or concurrency limiting itself — use Run for
// that — but is exposed for scenarios that need direct control (e.g.
// slow-body's custom body writer and connection semantics).
func (c *Client) Do(ctx context.Context, req Request) Result {
	res, _ := c.doCapture(ctx, req, false)
	return res
}

// DoCapture behaves like Do but also returns the response body, for setup
// calls (e.g. bootstrapping a login token) that need to read a field out of
// the response. Load-generating scenario loops should use Do/Run instead,
// since capturing bodies for every request would add unnecessary overhead.
func (c *Client) DoCapture(ctx context.Context, req Request) (Result, []byte) {
	return c.doCapture(ctx, req, true)
}

func (c *Client) doCapture(ctx context.Context, req Request, capture bool) (Result, []byte) {
	start := time.Now()

	var bodyReader io.Reader
	if req.BodyWriter != nil {
		pr, pw := io.Pipe()
		go func() {
			err := req.BodyWriter(ctx, pw)
			pw.CloseWithError(err)
		}()
		bodyReader = pr
	} else if req.Body != nil {
		bodyReader = strings.NewReader(string(req.Body))
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bodyReader)
	if err != nil {
		return Result{Target: req.Target, Err: err, Latency: time.Since(start), At: start}, nil
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	if httpReq.Header.Get("Content-Type") == "" && bodyReader != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(httpReq)
	latency := time.Since(start)
	if err != nil {
		return Result{Target: req.Target, Err: err, Latency: latency, At: start}, nil
	}
	defer resp.Body.Close()

	var body []byte
	if capture {
		body, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap at 1MB, matches server body limit
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}

	return Result{
		Target:     req.Target,
		StatusCode: resp.StatusCode,
		Latency:    latency,
		RetryAfter: resp.Header.Get("Retry-After"),
		At:         start,
	}, body
}

// Run executes requests produced by next() using the client's worker pool
// and RPS pacing, until next() returns ok=false or ctx is done. Each
// produced request is dispatched to onResult (called concurrently from
// worker goroutines — onResult must be safe for concurrent use, e.g. guarded
// by a mutex or implemented with a channel).
func (c *Client) Run(ctx context.Context, next func() (Request, bool), onResult func(Result)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, c.concurrency)

	for {
		if ctx.Err() != nil {
			break
		}
		req, ok := next()
		if !ok {
			break
		}
		if c.limiter != nil {
			if !c.limiter.Wait(ctx) {
				break
			}
		}
		acquired := false
		select {
		case sem <- struct{}{}:
			acquired = true
		case <-ctx.Done():
		}
		if !acquired {
			break
		}
		wg.Add(1)
		go func(r Request) {
			defer wg.Done()
			defer func() { <-sem }()
			res := c.Do(ctx, r)
			onResult(res)
		}(req)
	}
	wg.Wait()
}

// Get issues a simple GET and is a convenience wrapper over Do.
func (c *Client) Get(ctx context.Context, target, url string, headers map[string]string) Result {
	return c.Do(ctx, Request{Target: target, Method: http.MethodGet, URL: url, Headers: headers})
}

// Health polls url repeatedly at the given interval until ctx is done,
// recording each result via onResult. Intended to run in its own goroutine
// alongside a load-generating scenario to confirm the service keeps
// responding.
func (c *Client) Health(ctx context.Context, target, url string, interval time.Duration, onResult func(Result)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			onResult(c.Get(ctx, target, url, nil))
		}
	}
}

// String renders a Request for debugging.
func (r Request) String() string {
	return fmt.Sprintf("%s %s (%s)", r.Method, r.URL, r.Target)
}
