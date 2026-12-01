package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"restest/internal/ui"
	"strconv"
	"strings"
	"sync"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&contract{})
}

// contract runs the same session/brute-force assertions from
// docs-and-reports/CONTRACT.md against every target, so a stack that drifts from the
// contract fails here even if its own test suite passes. Each check is
// recorded as PASS/FAIL in the report and any FAIL makes restest exit 1.
//
// The checks share one client IP, so they are ordered to fit the default
// per-IP budgets (register 3/min, login 5/min per IP+email and 20/min per
// IP, refresh 10/min) on a freshly started API: start.sh restarts every API
// before each scenario. Setup calls that hit 429 wait for Retry-After and
// retry once.
type contract struct{}

func (s *contract) Name() string { return "contract" }

func (s *contract) Describe() string {
	return "asserts the shared contract on every target: length-only password policy, generic 409 on duplicate register, logout revokes the refresh token, concurrent refresh rotates exactly once, parallel wrong passwords still lock, and a login spray across emails is throttled per IP"
}

const (
	contractPassword     = "restest contract passphrase" // 12+ chars, no upper/digit/symbol: must be accepted
	contractWeakPassword = "Sh0rt!pass1"                 // 11 chars: must be rejected
	contractWrong        = "definitely-not-the-password"
	contractRefreshRace  = 6
	contractLockAttempts = 5
	contractSprayMax     = 30
	// Parallel logins each run Argon2id; with four APIs sharing one machine
	// that can exceed the default 5s request timeout, and a timeout would
	// read as a failed check.
	contractTimeout = 30 * time.Second
)

type contractRun struct {
	ctx    context.Context
	rc     RunContext
	client *client.Client
	base   string
}

func (s *contract) Run(ctx context.Context, rc RunContext) error {
	timeout := rc.Client.Timeout()
	if timeout < contractTimeout {
		timeout = contractTimeout
	}
	r := &contractRun{
		ctx: ctx, rc: rc, base: strings.TrimRight(rc.BaseURL, "/"),
		client: client.New(client.Options{Timeout: timeout, Concurrency: contractRefreshRace}),
	}
	stamp := time.Now().UnixNano()
	userA := fmt.Sprintf("restest-contract-a-%d@example.test", stamp)
	userL := fmt.Sprintf("restest-contract-lock-%d@example.test", stamp)

	// 1. Password policy: a long passphrase without composition is valid.
	res, body := r.post("/api/v1/auth/register", map[string]string{"email": userA, "password": contractPassword}, "", true)
	r.check("password: 12+ chars without composition accepted", res.StatusCode == http.StatusCreated,
		fmt.Sprintf("register got HTTP %d %s", res.StatusCode, short(body)))

	// 2. Duplicate register must not confirm the email in the message.
	res, body = r.post("/api/v1/auth/register", map[string]string{"email": userA, "password": contractPassword}, "", true)
	detail := strings.ToLower(jsonField(body, "detail"))
	leaks := strings.Contains(detail, "already") || strings.Contains(detail, "exist") ||
		strings.Contains(detail, "in use") || strings.Contains(detail, "registered")
	r.check("register: duplicate gives 409 without confirming the email", res.StatusCode == http.StatusConflict && !leaks,
		fmt.Sprintf("HTTP %d detail=%q", res.StatusCode, detail))

	// 3. Password policy: 11 chars is rejected even with full composition.
	res, body = r.post("/api/v1/auth/register", map[string]string{"email": "weak-" + userA, "password": contractWeakPassword}, "", true)
	r.check("password: 11 chars rejected", res.StatusCode == http.StatusBadRequest,
		fmt.Sprintf("HTTP %d %s", res.StatusCode, short(body)))

	// 4. Logout must revoke the refresh token, not just deny the access jti.
	access, refresh, err := r.login(userA, contractPassword)
	if err != nil {
		r.check("logout: refresh token revoked", false, err.Error())
	} else {
		res, _ = r.post("/api/v1/auth/logout", nil, access, false)
		if res.StatusCode != http.StatusNoContent {
			r.check("logout: refresh token revoked", false, fmt.Sprintf("logout got HTTP %d", res.StatusCode))
		} else {
			res, _ = r.post("/api/v1/auth/refresh", map[string]string{"refreshToken": refresh}, "", false)
			r.check("logout: refresh token revoked", res.StatusCode == http.StatusUnauthorized,
				fmt.Sprintf("refresh after logout got HTTP %d (want 401)", res.StatusCode))
		}
	}

	// 5. Concurrent refresh with the same token: exactly one rotation wins.
	_, refresh, err = r.login(userA, contractPassword)
	if err != nil {
		r.check("refresh: concurrent rotation succeeds exactly once", false, err.Error())
	} else {
		codes := r.parallel(contractRefreshRace, func() client.Result {
			res, _ := r.post("/api/v1/auth/refresh", map[string]string{"refreshToken": refresh}, "", false)
			return res
		})
		r.check("refresh: concurrent rotation succeeds exactly once", count(codes, http.StatusOK) == 1,
			fmt.Sprintf("%d parallel refreshes -> %v", contractRefreshRace, codes))
	}

	// 6. Parallel wrong passwords must still reach the lockout threshold.
	// The account has a fresh IP+email bucket, so all 5 reach the service;
	// with an atomic counter the 5th failure answers 423.
	res, body = r.post("/api/v1/auth/register", map[string]string{"email": userL, "password": contractPassword}, "", true)
	if res.StatusCode != http.StatusCreated {
		r.check("lockout: parallel failures still lock", false, fmt.Sprintf("setup register got HTTP %d %s", res.StatusCode, short(body)))
	} else {
		codes := r.parallel(contractLockAttempts, func() client.Result {
			res, _ := r.post("/api/v1/auth/login", map[string]string{"email": userL, "password": contractWrong}, "", false)
			return res
		})
		r.check("lockout: parallel failures still lock", count(codes, http.StatusLocked) >= 1,
			fmt.Sprintf("%d parallel wrong passwords -> %v (want a 423)", contractLockAttempts, codes))
	}

	// 7. Password spray: one attempt per email from the same IP must still be
	// throttled by the per-IP login limit. Runs last because it drains it.
	hit := 0
	var retryAfter string
	for i := 1; i <= contractSprayMax; i++ {
		res, _ := r.post("/api/v1/auth/login",
			map[string]string{"email": fmt.Sprintf("restest-spray-%d-%d@example.test", stamp, i), "password": contractWrong}, "", false)
		if res.StatusCode == http.StatusTooManyRequests {
			hit, retryAfter = i, res.RetryAfter
			break
		}
	}
	r.check("login: spray across emails hits per-IP limit", hit > 0 && retryAfter != "",
		fmt.Sprintf("first 429 at attempt %d of %d (Retry-After=%q)", hit, contractSprayMax, retryAfter))

	return nil
}

func (r *contractRun) check(name string, passed bool, detail string) {
	verdict, level := "PASS", ui.OK
	if !passed {
		verdict, level = "FAIL", ui.Find
	}
	ui.Logf(r.rc.Out, level, r.rc.TargetName, "contract: %s %s — %s", verdict, name, detail)
	r.rc.Agg.AddCheck(r.rc.TargetName, name, passed, detail)
}

// post sends a JSON POST. With retry429, a 429 waits for Retry-After (capped
// at 60s) and retries once, so setup calls survive the tight register limit.
func (r *contractRun) post(path string, payload any, bearer string, retry429 bool) (client.Result, []byte) {
	var data []byte
	if payload != nil {
		data, _ = json.Marshal(payload)
	}
	req := client.Request{Target: r.rc.TargetName, Method: http.MethodPost, URL: r.base + path, Body: data, Headers: map[string]string{}}
	if bearer != "" {
		req.Headers["Authorization"] = "Bearer " + bearer
	}
	res, body := r.client.DoCapture(r.ctx, req)
	r.rc.Agg.AddRequest(res)
	if retry429 && res.StatusCode == http.StatusTooManyRequests {
		wait, err := strconv.Atoi(res.RetryAfter)
		if err != nil || wait <= 0 || wait > 60 {
			wait = 60
		}
		ui.Logf(r.rc.Out, ui.Load, r.rc.TargetName, "contract: %s rate limited, waiting %ds", path, wait)
		select {
		case <-time.After(time.Duration(wait) * time.Second):
		case <-r.ctx.Done():
			return res, body
		}
		res, body = r.client.DoCapture(r.ctx, req)
		r.rc.Agg.AddRequest(res)
	}
	return res, body
}

func (r *contractRun) login(email, password string) (access, refresh string, err error) {
	res, body := r.post("/api/v1/auth/login", map[string]string{"email": email, "password": password}, "", false)
	if res.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("setup login got HTTP %d %s", res.StatusCode, short(body))
	}
	return jsonField(body, "accessToken"), jsonField(body, "refreshToken"), nil
}

// parallel fires n copies of fn at once (released together) and returns the
// status codes.
func (r *contractRun) parallel(n int, fn func() client.Result) []int {
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i] = fn().StatusCode
		}(i)
	}
	close(start)
	wg.Wait()
	return codes
}

func count(codes []int, want int) int {
	n := 0
	for _, c := range codes {
		if c == want {
			n++
		}
	}
	return n
}

func jsonField(body []byte, field string) string {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return ""
	}
	v, _ := m[field].(string)
	return v
}

func short(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}
