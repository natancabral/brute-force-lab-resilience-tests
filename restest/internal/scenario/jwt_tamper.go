package scenario

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"restest/internal/ui"
	"strings"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&jwtTamper{})
}

// jwtTamper tries a handful of classic JWT attack shapes against a
// protected endpoint: an "alg: none" token, an HS256-signed token forged
// using the server's own (public) identifiers as if they were an HMAC
// secret (the "RS/EdDSA-to-HMAC algorithm confusion" attack), a token with
// its payload tampered to claim the ADMIN role, and a structurally garbage
// token. Every one of these must be rejected with 401 — any 2xx is a
// critical authentication-bypass finding.
type jwtTamper struct{}

func (s *jwtTamper) Name() string { return "jwt-tamper" }

func (s *jwtTamper) Describe() string {
	return "sends forged/tampered JWTs (alg:none, HS256 algorithm-confusion, role-escalated payload, garbage) at a protected endpoint, flagging any 2xx as a critical auth-bypass finding"
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *jwtTamper) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	productsURL := base + "/api/v1/products"
	now := time.Now().Unix()

	claims := map[string]any{
		"iss": "forged", "aud": "forged", "sub": "00000000-0000-0000-0000-000000000000",
		"role": "ADMIN", "jti": "forged-jti", "iat": now, "nbf": now, "exp": now + 3600,
	}
	claimsJSON, _ := json.Marshal(claims)
	payloadB64 := b64url(claimsJSON)

	attempts := map[string]string{
		"alg:none": b64url([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + payloadB64 + ".",

		"HS256 algorithm-confusion (signed with a guessed/public string as secret)": func() string {
			header := b64url([]byte(`{"alg":"HS256","typ":"JWT"}`))
			signingInput := header + "." + payloadB64
			mac := hmac.New(sha256.New, []byte("shop-api-public-key-guess"))
			mac.Write([]byte(signingInput))
			return signingInput + "." + b64url(mac.Sum(nil))
		}(),

		"EdDSA header with garbage signature": func() string {
			header := b64url([]byte(`{"alg":"EdDSA","typ":"JWT","kid":"forged"}`))
			return header + "." + payloadB64 + "." + b64url([]byte("not-a-real-signature-at-all-just-garbage-bytes"))
		}(),

		"structurally invalid (not three base64url segments)": "this.is.not.a.valid.jwt.at.all",

		"empty bearer token": "",
	}

	findings := 0
	for label, token := range attempts {
		res := rc.Client.Do(ctx, client.Request{
			Target: rc.TargetName, Method: http.MethodGet, URL: productsURL,
			Headers: map[string]string{"Authorization": "Bearer " + token},
		})
		rc.Agg.AddRequest(res)
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			findings++
			ui.Logf(rc.Out, ui.Crit, rc.TargetName, "jwt-tamper: CRITICAL FINDING — %q accepted (HTTP %d), authentication bypass", label, res.StatusCode)
		} else if res.StatusCode != http.StatusUnauthorized {
			ui.Logf(rc.Out, ui.Warn, rc.TargetName, "jwt-tamper: note — %q got HTTP %d (expected 401)", label, res.StatusCode)
		}
	}

	if findings == 0 {
		ui.Logf(rc.Out, ui.OK, rc.TargetName, "jwt-tamper: no findings — all %d forged/tampered tokens were rejected", len(attempts))
	} else {
		ui.Logf(rc.Out, ui.Crit, rc.TargetName, "jwt-tamper: %d CRITICAL finding(s) — see lines above", findings)
	}
	return nil
}
