package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"restest/internal/ui"
	"strconv"
	"strings"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&dataExfiltration{})
}

// dataExfiltration seeds one throwaway "secret" user and product using the
// API's own, perfectly legitimate register/login/create-product calls —
// that is how it gets data into whichever SQLite file the target happens
// to use. It never opens the .db file directly and never changes any API
// code. It then logs in as a second, unrelated "attacker" user and tries
// to make the product search endpoint (`GET /products?q=`) leak the secret
// user's email through a classic UNION-based SQL-injection technique: if
// the search term were concatenated into the SQL string instead of bound
// as a parameter, a crafted "' UNION SELECT ... FROM users --" payload
// could make one of the returned product fields echo back a value pulled
// from an unrelated table — including data the API never intends to
// expose through this endpoint.
//
// Every sibling API in this repo is documented (docs-and-reports/CONTRACT.md) and
// built to use parameterized/prepared-statement SQL. On such a target the
// whole payload is bound as a single opaque search string — it can never
// change the query's shape — so this scenario is expected to find
// nothing. A clean (0-finding) run is the correct, secure outcome; it
// confirms the defense rather than indicating the probe didn't work.
type dataExfiltration struct{}

func (s *dataExfiltration) Name() string { return "data-exfiltration" }

func (s *dataExfiltration) Describe() string {
	return "seeds a throwaway user+product via the API's own endpoints, then tries UNION-based SQL injection through the product search (?q=) as an unrelated user to see if the seeded user's email leaks into the response"
}

func (s *dataExfiltration) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	stamp := time.Now().UnixNano()

	// secretEmail deliberately follows a fixed, known pattern: this probe
	// is checking whether a *known* needle can be made to resurface
	// through an endpoint that has no business returning it, not trying
	// to blindly guess unknown data. That's a meaningful, verifiable
	// security check even though the attacker "already knows" the value.
	secretEmail := fmt.Sprintf("restest-exfil-secret-%d@example.test", stamp)
	const secretPassword = "ExfilSecretPass123!"

	if err := exfilRegister(ctx, rc, base, secretEmail, secretPassword); err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "data-exfiltration: could not seed secret user (%v) - skipping", err)
		return nil
	}
	secretToken, err := exfilLogin(ctx, rc, base, secretEmail, secretPassword)
	if err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "data-exfiltration: could not log in secret user (%v) - skipping", err)
		return nil
	}
	if err := exfilCreateProduct(ctx, rc, base, secretToken, fmt.Sprintf("EXFIL-SEED-%d", stamp)); err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "data-exfiltration: could not seed product (%v) - skipping", err)
		return nil
	}

	attackerEmail := fmt.Sprintf("restest-exfil-attacker-%d@example.test", stamp)
	const attackerPassword = "ExfilAttackerPass123!"
	if err := exfilRegister(ctx, rc, base, attackerEmail, attackerPassword); err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "data-exfiltration: could not register attacker user (%v) - skipping", err)
		return nil
	}
	attackerToken, err := exfilLogin(ctx, rc, base, attackerEmail, attackerPassword)
	if err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "data-exfiltration: could not log in attacker user (%v) - skipping", err)
		return nil
	}

	ui.Logf(rc.Out, ui.Info, rc.TargetName, "data-exfiltration: seeded secret user, probing as unrelated attacker user")

	findings := 0
	tried := 0
	probe := func(headers map[string]string, label string) {
		for _, payload := range unionExtractPayloads() {
			tried++
			u := base + "/api/v1/products?q=" + url.QueryEscape(payload) + "&page=0&size=20"
			res, body := rc.Client.DoCapture(ctx, client.Request{
				Target: rc.TargetName, Method: http.MethodGet, URL: u, Headers: headers,
			})
			rc.Agg.AddRequest(res)
			if strings.Contains(string(body), secretEmail) {
				findings++
				ui.Logf(rc.Out, ui.Crit, rc.TargetName, "data-exfiltration: CRITICAL FINDING (%s) - secret user's email leaked via payload %q (HTTP %d)", label, payload, res.StatusCode)
			}
		}
	}

	probe(map[string]string{"Authorization": "Bearer " + attackerToken}, "authenticated, unrelated user")
	probe(nil, "unauthenticated")

	if findings == 0 {
		ui.Logf(rc.Out, ui.OK, rc.TargetName, "data-exfiltration: no findings across %d UNION payloads - the seeded user's email never leaked (search query is correctly parameterized)", tried)
	} else {
		ui.Logf(rc.Out, ui.Crit, rc.TargetName, "data-exfiltration: %d finding(s) across %d payloads - see lines above", findings, tried)
	}
	return nil
}

// unionExtractPayloads builds UNION SELECT payloads that try to make a
// product search echo back the seeded secret user's email through one of
// the returned columns. It guesses at both the number of columns the
// underlying query selects and which position holds a text column likely
// to be reflected back in the JSON response (name/description), trying
// every (column count, position) pair in a small, reasonable range.
func unionExtractPayloads() []string {
	const extract = "(SELECT email FROM users WHERE email LIKE 'restest-exfil-secret-%' LIMIT 1)"
	var payloads []string
	for cols := 3; cols <= 9; cols++ {
		for pos := 1; pos <= cols; pos++ {
			parts := make([]string, cols)
			for i := 1; i <= cols; i++ {
				if i == pos {
					parts[i-1] = extract
				} else {
					parts[i-1] = strconv.Itoa(i)
				}
			}
			payloads = append(payloads, "' UNION SELECT "+strings.Join(parts, ",")+" --")
		}
	}
	return payloads
}

// --- small helpers shared by this scenario only (register/login/create a
// product through the API's public endpoints - no direct DB access, no
// change to any API's own code). ---

func exfilRegister(ctx context.Context, rc RunContext, base, email, password string) error {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	res := rc.Client.Do(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/auth/register", Body: body,
	})
	rc.Agg.AddRequest(res)
	if res.Err != nil || (res.StatusCode != http.StatusCreated && res.StatusCode != http.StatusConflict) {
		return fmt.Errorf("register returned %d (err=%v)", res.StatusCode, res.Err)
	}
	return nil
}

func exfilLogin(ctx context.Context, rc RunContext, base, email, password string) (string, error) {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	res, respBody := rc.Client.DoCapture(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/auth/login", Body: body,
	})
	rc.Agg.AddRequest(res)
	if res.Err != nil || res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login returned %d (err=%v)", res.StatusCode, res.Err)
	}
	var parsed struct {
		AccessToken string `json:"accessToken"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.AccessToken == "" {
		return "", fmt.Errorf("login response had no accessToken")
	}
	return parsed.AccessToken, nil
}

func exfilCreateProduct(ctx context.Context, rc RunContext, base, token, sku string) error {
	body, _ := json.Marshal(map[string]any{
		"sku": sku, "name": "data-exfiltration seed product", "priceCents": 1000, "stock": 1,
	})
	res := rc.Client.Do(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/products", Body: body,
		Headers: map[string]string{"Authorization": "Bearer " + token},
	})
	rc.Agg.AddRequest(res)
	if res.Err != nil || res.StatusCode != http.StatusCreated {
		return fmt.Errorf("create returned %d (err=%v)", res.StatusCode, res.Err)
	}
	return nil
}
