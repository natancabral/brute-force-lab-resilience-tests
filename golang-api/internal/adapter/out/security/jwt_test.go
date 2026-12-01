package security_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"golang-api/internal/adapter/out/security"
	"golang-api/internal/domain"
)

func newIssuer(t *testing.T) *security.EdDSAIssuer {
	t.Helper()
	keys, err := security.LoadOrGenerateKeyPair(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	return security.NewEdDSAIssuer(keys, "iss", "aud", 10*time.Minute)
}

func TestIssueAndValidateAccessToken(t *testing.T) {
	issuer := newIssuer(t)
	token, jti, _, err := issuer.IssueAccessToken("user-1", domain.RoleUser)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	claims, err := issuer.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if claims.Subject != "user-1" || claims.JTI != jti || claims.Role != string(domain.RoleUser) {
		t.Fatalf("unexpected claims: %+v", claims)
	}
}

func TestValidateAccessToken_RejectsAlgNone(t *testing.T) {
	issuer := newIssuer(t)

	// Craft a token using alg:none, claiming the same subject.
	token := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "user-1", "iss": "iss", "aud": "aud",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	signed, err := token.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none token: %v", err)
	}

	if _, err := issuer.ValidateAccessToken(signed); err == nil {
		t.Fatalf("expected alg:none token to be rejected")
	}
}

func TestValidateAccessToken_RejectsAlgConfusion(t *testing.T) {
	issuer := newIssuer(t)

	// Craft an HS256 token (algorithm confusion attempt), signed with an
	// attacker-chosen secret.
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "user-1", "iss": "iss", "aud": "aud",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	signed, err := token.SignedString([]byte("attacker-secret"))
	if err != nil {
		t.Fatalf("sign hs256 token: %v", err)
	}

	if _, err := issuer.ValidateAccessToken(signed); err == nil {
		t.Fatalf("expected HS256 alg-confusion token to be rejected")
	}
}

func TestValidateAccessToken_RejectsTampered(t *testing.T) {
	issuer := newIssuer(t)
	token, _, _, err := issuer.IssueAccessToken("user-1", domain.RoleUser)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	tampered := token[:len(token)-2] + "xx"
	if _, err := issuer.ValidateAccessToken(tampered); err == nil {
		t.Fatalf("expected tampered token to be rejected")
	}
}

func TestPasswordHashAndVerify(t *testing.T) {
	h := security.NewArgon2idHasher()
	encoded, err := h.Hash("correct horse battery staple!1")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !h.Verify("correct horse battery staple!1", encoded) {
		t.Fatalf("expected verify to succeed for correct password")
	}
	if h.Verify("wrong password", encoded) {
		t.Fatalf("expected verify to fail for wrong password")
	}
	if h.DummyHash() == "" {
		t.Fatalf("expected a non-empty dummy hash")
	}
}
