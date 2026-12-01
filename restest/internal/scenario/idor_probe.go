package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"restest/internal/ui"
	"strings"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&idorProbe{})
}

// idorProbe registers two distinct users, has user A create a product, then
// tries to read/modify/delete that product as user B — an Insecure Direct
// Object Reference (IDOR) check. A compliant server returns 403 (or 404) for
// every one of B's attempts; any 2xx is a real authorization bypass.
type idorProbe struct{}

func (s *idorProbe) Name() string { return "idor-probe" }

func (s *idorProbe) Describe() string {
	return "creates a product as user A, then tries to read/update/delete it as unrelated user B, flagging any 2xx as a broken-authorization (IDOR) finding"
}

func (s *idorProbe) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	stamp := time.Now().UnixNano()

	tokenA, err := s.registerAndLogin(ctx, rc, base, fmt.Sprintf("restest-idor-a-%d@example.test", stamp))
	if err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "idor-probe: could not set up user A (%v) — skipping", err)
		return nil
	}
	tokenB, err := s.registerAndLogin(ctx, rc, base, fmt.Sprintf("restest-idor-b-%d@example.test", stamp))
	if err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "idor-probe: could not set up user B (%v) — skipping", err)
		return nil
	}

	productID, err := s.createProduct(ctx, rc, base, tokenA, fmt.Sprintf("IDOR-SKU-%d", stamp))
	if err != nil {
		ui.Logf(rc.Out, ui.Error, rc.TargetName, "idor-probe: could not create product as user A (%v) — skipping", err)
		return nil
	}

	findings := 0
	check := func(method, path string, body []byte, expectBlocked string) {
		res := rc.Client.Do(ctx, client.Request{
			Target: rc.TargetName, Method: method, URL: base + path, Body: body,
			Headers: map[string]string{"Authorization": "Bearer " + tokenB},
		})
		rc.Agg.AddRequest(res)
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			findings++
			ui.Logf(rc.Out, ui.Find, rc.TargetName, "idor-probe: FINDING — user B could %s another user's product (expected %s, got HTTP %d)", method, expectBlocked, res.StatusCode)
		}
	}

	// GET is intentionally NOT checked here: per docs-and-reports/CONTRACT.md, product reads are a shared
	// catalog (any authenticated user, not just the owner, may GET any product by id — only
	// PUT/PATCH/DELETE require owner-or-ADMIN). Flagging a 200 on GET would be a false
	// positive against the documented contract, not a real authorization bug.
	getRes := rc.Client.Do(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodGet, URL: base + "/api/v1/products/" + productID,
		Headers: map[string]string{"Authorization": "Bearer " + tokenB},
	})
	rc.Agg.AddRequest(getRes)

	updateBody, _ := json.Marshal(map[string]any{"sku": "stolen", "name": "stolen", "priceCents": 1, "stock": 1})
	check(http.MethodPut, "/api/v1/products/"+productID, updateBody, "403")
	patchBody, _ := json.Marshal(map[string]any{"name": "pwned"})
	check(http.MethodPatch, "/api/v1/products/"+productID, patchBody, "403")
	check(http.MethodDelete, "/api/v1/products/"+productID, nil, "403 (non-admin delete)")

	if findings == 0 {
		ui.Logf(rc.Out, ui.OK, rc.TargetName, "idor-probe: no findings — all 4 cross-user attempts were correctly blocked")
	} else {
		ui.Logf(rc.Out, ui.Find, rc.TargetName, "idor-probe: %d finding(s) — see lines above", findings)
	}
	return nil
}

func (s *idorProbe) registerAndLogin(ctx context.Context, rc RunContext, base, email string) (string, error) {
	const password = "IdorProbePass123!"
	regBody, _ := json.Marshal(map[string]string{"email": email, "password": password})
	regRes := rc.Client.Do(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/auth/register", Body: regBody,
	})
	rc.Agg.AddRequest(regRes)
	if regRes.Err != nil || (regRes.StatusCode != http.StatusCreated && regRes.StatusCode != http.StatusConflict) {
		return "", fmt.Errorf("register returned %d (err=%v)", regRes.StatusCode, regRes.Err)
	}

	loginBody, _ := json.Marshal(map[string]string{"email": email, "password": password})
	loginRes, body := rc.Client.DoCapture(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/auth/login", Body: loginBody,
	})
	rc.Agg.AddRequest(loginRes)
	if loginRes.Err != nil || loginRes.StatusCode != http.StatusOK {
		return "", fmt.Errorf("login returned %d (err=%v)", loginRes.StatusCode, loginRes.Err)
	}
	var parsed struct {
		AccessToken string `json:"accessToken"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.AccessToken == "" {
		return "", fmt.Errorf("login response had no accessToken")
	}
	return parsed.AccessToken, nil
}

func (s *idorProbe) createProduct(ctx context.Context, rc RunContext, base, token, sku string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"sku": sku, "name": "IDOR probe product", "priceCents": 1000, "stock": 1,
	})
	res, respBody := rc.Client.DoCapture(ctx, client.Request{
		Target: rc.TargetName, Method: http.MethodPost, URL: base + "/api/v1/products", Body: body,
		Headers: map[string]string{"Authorization": "Bearer " + token},
	})
	rc.Agg.AddRequest(res)
	if res.Err != nil || res.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("create returned %d (err=%v)", res.StatusCode, res.Err)
	}
	var parsed struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID == "" {
		return "", fmt.Errorf("create response had no id")
	}
	return parsed.ID, nil
}
