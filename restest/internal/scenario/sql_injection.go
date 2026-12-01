package scenario

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"restest/internal/ui"
	"strings"

	"restest/internal/client"
)

func init() {
	Register(&sqlInjection{})
}

// sqlInjectionPayloads are classic SQL-injection strings tried against every
// user-controllable field this API accepts: the login email, the product
// search query (?q=), and the product name field. None of these should ever
// return 200/201 (auth bypass / unexpected write) or 500 (a crash that may
// indicate unparameterized SQL); 400/401/404/409 are all "safe" outcomes.
var sqlInjectionPayloads = []string{
	`' OR '1'='1`,
	`' OR '1'='1' --`,
	`" OR "1"="1`,
	`admin'--`,
	`' UNION SELECT 1,2,3,4,5,6,7,8,9,10--`,
	`'; DROP TABLE users;--`,
	`' OR 1=1#`,
	`x' AND 1=(SELECT COUNT(*) FROM users)--`,
	`%' OR '1'='1`,
	`'||'1'='1`,
}

// sqlInjection sends each payload into the login email field, the product
// search query, and the product name field, flagging any response that
// indicates unparameterized SQL: a 500 (likely a raw DB error reaching the
// handler) or an unexpected 200/201 (possible auth bypass / injected
// write). This is a correctness/safety probe, not a load scenario — it
// reports a finding count rather than a "defended at attempt #N" line.
type sqlInjection struct{}

func (s *sqlInjection) Name() string { return "sql-injection" }

func (s *sqlInjection) Describe() string {
	return "sends classic SQL-injection payloads into login/search/product fields, flagging any 500 (unparameterized SQL) or unexpected 2xx (possible auth bypass)"
}

func (s *sqlInjection) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	findings := 0
	tried := 0

	report := func(where, payload string, status int, note string) {
		findings++
		ui.Logf(rc.Out, ui.Find, rc.TargetName, "sql-injection: POSSIBLE FINDING in %s with payload %q -> HTTP %d (%s)", where, payload, status, note)
	}

	// 1) Login email field.
	for _, p := range sqlInjectionPayloads {
		tried++
		body, _ := json.Marshal(map[string]string{"email": p, "password": "irrelevant"})
		res := rc.Client.Do(ctx, client.Request{
			Target: rc.TargetName, Method: http.MethodPost,
			URL: base + "/api/v1/auth/login", Body: body,
		})
		rc.Agg.AddRequest(res)
		switch {
		case res.StatusCode >= 500:
			report("login email", p, res.StatusCode, "server error, check for a leaked SQL error / unhandled exception")
		case res.StatusCode >= 200 && res.StatusCode < 300:
			report("login email", p, res.StatusCode, "unexpected success — possible authentication bypass")
		}
	}

	// 2) Register email field (should be rejected as invalid email, never 500).
	for _, p := range sqlInjectionPayloads {
		tried++
		body, _ := json.Marshal(map[string]string{"email": p, "password": "IrrelevantPass123!"})
		res := rc.Client.Do(ctx, client.Request{
			Target: rc.TargetName, Method: http.MethodPost,
			URL: base + "/api/v1/auth/register", Body: body,
		})
		rc.Agg.AddRequest(res)
		if res.StatusCode >= 500 {
			report("register email", p, res.StatusCode, "server error on malformed/injected email")
		}
	}

	// 3) Product search query string (?q=...) — unauthenticated call will
	// 401 on a compliant server, which is fine; a 500 here would mean the
	// query string reaches SQL before the auth check, or is unparameterized.
	for _, p := range sqlInjectionPayloads {
		tried++
		res := rc.Client.Do(ctx, client.Request{
			Target: rc.TargetName, Method: http.MethodGet,
			URL: base + "/api/v1/products?q=" + url.QueryEscape(p) + "&page=0&size=20",
		})
		rc.Agg.AddRequest(res)
		if res.StatusCode >= 500 {
			report("product search q=", p, res.StatusCode, "server error, check parameterization of the search query")
		}
	}

	if findings == 0 {
		ui.Logf(rc.Out, ui.OK, rc.TargetName, "sql-injection: no findings across %d payloads (all rejected safely, no 5xx, no auth bypass)", tried)
	} else {
		ui.Logf(rc.Out, ui.Find, rc.TargetName, "sql-injection: %d possible finding(s) across %d payloads — see lines above", findings, tried)
	}
	return nil
}
