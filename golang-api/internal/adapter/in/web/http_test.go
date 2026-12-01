package web_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang-api/internal/config"
	"golang-api/internal/testutil"
)

func doJSON(t *testing.T, handler http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestHealthAndReady(t *testing.T) {
	app := testutil.NewApp(t, nil)

	rec := doJSON(t, app.Handler, http.MethodGet, "/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, app.Handler, http.MethodGet, "/ready", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSecurityHeadersPresent(t *testing.T) {
	app := testutil.NewApp(t, nil)
	rec := doJSON(t, app.Handler, http.MethodGet, "/health", "", nil)

	for _, h := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("expected header %s to be set", h)
		}
	}
	if rec.Header().Get("Server") != "" {
		t.Errorf("expected no Server header")
	}
}

type tokenPair struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int64  `json:"expiresIn"`
}

func registerAndLogin(t *testing.T, handler http.Handler, email, password string) tokenPair {
	t.Helper()
	rec := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register", "", map[string]string{"email": email, "password": password})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, handler, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"email": email, "password": password})
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	return decodeBody[tokenPair](t, rec)
}

func TestRegisterLoginProductFlow(t *testing.T) {
	app := testutil.NewApp(t, nil)
	pair := registerAndLogin(t, app.Handler, "flow@example.com", "FlowPassw0rd!")

	rec := doJSON(t, app.Handler, http.MethodPost, "/api/v1/products", pair.AccessToken, map[string]any{
		"sku": "SKU-X", "name": "Thing", "description": "d", "priceCents": 999, "stock": 3, "active": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create product failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, app.Handler, http.MethodGet, "/api/v1/products", pair.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list products failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestProductRequiresAuth(t *testing.T) {
	app := testutil.NewApp(t, nil)
	rec := doJSON(t, app.Handler, http.MethodGet, "/api/v1/products", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
}

func TestDeleteRequiresAdminRole(t *testing.T) {
	app := testutil.NewApp(t, nil)
	pair := registerAndLogin(t, app.Handler, "deleter@example.com", "DeletePassw0rd!")

	rec := doJSON(t, app.Handler, http.MethodPost, "/api/v1/products", pair.AccessToken, map[string]any{
		"sku": "SKU-DEL", "name": "ToDelete", "priceCents": 1, "stock": 1, "active": true,
	})
	created := decodeBody[struct {
		ID string `json:"id"`
	}](t, rec)

	rec = doJSON(t, app.Handler, http.MethodDelete, "/api/v1/products/"+created.ID, pair.AccessToken, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin delete, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestLoginRateLimiting429(t *testing.T) {
	app := testutil.NewApp(t, func(c *config.Config) {
		c.RateLimitLoginPerMin = 2 // small limit so the test is fast and deterministic
	})

	_ = doJSON(t, app.Handler, http.MethodPost, "/api/v1/auth/register", "", map[string]string{"email": "rl@example.com", "password": "RateLimitPassw0rd!"})

	saw429 := false
	for i := 0; i < 6; i++ {
		rec := doJSON(t, app.Handler, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"email": "rl@example.com", "password": "wrong-password"})
		if rec.Code == http.StatusTooManyRequests {
			saw429 = true
			if rec.Header().Get("Retry-After") == "" {
				t.Errorf("expected Retry-After header on 429 response")
			}
			break
		}
	}
	if !saw429 {
		t.Fatalf("expected to observe a 429 within 6 rapid login attempts")
	}
}

func TestMetricsRequiresAdminOrLoopback(t *testing.T) {
	app := testutil.NewApp(t, nil)

	// httptest requests have RemoteAddr "192.0.2.1:1234" by default (a
	// non-loopback test address), so an unauthenticated request should be
	// forbidden.
	rec := doJSON(t, app.Handler, http.MethodGet, "/metrics", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback/non-admin metrics access, got %d", rec.Code)
	}
}
