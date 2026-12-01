package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClient_Do_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 1})
	res := c.Do(context.Background(), Request{Target: "t", Method: http.MethodGet, URL: srv.URL})

	if res.Err != nil {
		t.Fatalf("unexpected error: %v", res.Err)
	}
	if res.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", res.StatusCode)
	}
	if !res.Succeeded() {
		t.Error("expected Succeeded() = true")
	}
}

func TestClient_Do_Defended(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 1})
	res := c.Do(context.Background(), Request{Target: "t", Method: http.MethodPost, URL: srv.URL})

	if !res.Defended() {
		t.Error("expected Defended() = true for 429")
	}
	if res.RetryAfter != "30" {
		t.Errorf("RetryAfter = %q, want %q", res.RetryAfter, "30")
	}
}

func TestClient_Do_TimesOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 20 * time.Millisecond, Concurrency: 1})
	res := c.Do(context.Background(), Request{Target: "t", Method: http.MethodGet, URL: srv.URL})

	if res.Err == nil {
		t.Error("expected a timeout error")
	}
}

func TestClient_DoCapture_ReturnsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"accessToken":"abc123"}`))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 1})
	res, body := c.DoCapture(context.Background(), Request{Target: "t", Method: http.MethodGet, URL: srv.URL})

	if res.Err != nil {
		t.Fatalf("unexpected error: %v", res.Err)
	}
	if string(body) != `{"accessToken":"abc123"}` {
		t.Errorf("body = %q, want the JSON payload", string(body))
	}
}

func TestClient_Run_RespectsConcurrencyLimit(t *testing.T) {
	var inFlight atomic.Int64
	var maxInFlight atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			cur := maxInFlight.Load()
			if n <= cur || maxInFlight.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	const concurrency = 3
	c := New(Options{Timeout: 2 * time.Second, Concurrency: concurrency})

	total := 20
	issued := 0
	var mu sync.Mutex
	next := func() (Request, bool) {
		mu.Lock()
		defer mu.Unlock()
		if issued >= total {
			return Request{}, false
		}
		issued++
		return Request{Target: "t", Method: http.MethodGet, URL: srv.URL}, true
	}

	var completed atomic.Int64
	c.Run(context.Background(), next, func(res Result) {
		completed.Add(1)
	})

	if completed.Load() != int64(total) {
		t.Errorf("completed = %d, want %d", completed.Load(), total)
	}
	if maxInFlight.Load() > int64(concurrency) {
		t.Errorf("maxInFlight = %d, want <= %d", maxInFlight.Load(), concurrency)
	}
}

func TestClient_Run_StopsOnContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 2})
	ctx, cancel := context.WithCancel(context.Background())

	var issued atomic.Int64
	next := func() (Request, bool) {
		if issued.Load() > 5 {
			cancel()
		}
		issued.Add(1)
		return Request{Target: "t", Method: http.MethodGet, URL: srv.URL}, true
	}

	done := make(chan struct{})
	go func() {
		c.Run(ctx, next, func(Result) {})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

func TestClient_Health_PollsUntilContextDone(t *testing.T) {
	var polls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	var results atomic.Int64
	c.Health(ctx, "t", srv.URL, 20*time.Millisecond, func(Result) {
		results.Add(1)
	})

	if results.Load() < 2 {
		t.Errorf("expected several health poll results, got %d", results.Load())
	}
}

func TestClient_Do_SlowBodyWriter(t *testing.T) {
	received := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 3)
		n, _ := r.Body.Read(body)
		received <- body[:n]
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, Concurrency: 1})

	res := c.Do(context.Background(), Request{
		Target: "t",
		Method: http.MethodPost,
		URL:    srv.URL,
		BodyWriter: func(ctx context.Context, w io.Writer) error {
			_, err := w.Write([]byte("abc"))
			return err
		},
	})
	if res.Err != nil {
		t.Fatalf("unexpected error: %v", res.Err)
	}
}
