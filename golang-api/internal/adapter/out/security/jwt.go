package security

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"golang-api/internal/application/port/out"
	"golang-api/internal/domain"
)

// clockSkew is the tolerance applied to iat/nbf/exp validation, per
// docs/CONTRACT.md.
const clockSkew = 30 * time.Second

// EdDSAIssuer implements out.TokenIssuer using EdDSA (Ed25519) signed JWTs.
// The signing algorithm is pinned: alg:none and HS/RS "confusion" tokens are
// rejected by construction, since Parse only accepts the EdDSA method.
type EdDSAIssuer struct {
	keys        *KeyPair
	issuer      string
	audience    string
	accessTTL   time.Duration
}

func NewEdDSAIssuer(keys *KeyPair, issuer, audience string, accessTTL time.Duration) *EdDSAIssuer {
	return &EdDSAIssuer{keys: keys, issuer: issuer, audience: audience, accessTTL: accessTTL}
}

type claims struct {
	Role string `json:"role"`
	jwt.RegisteredClaims
}

func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (i *EdDSAIssuer) IssueAccessToken(userID string, role domain.Role) (string, string, time.Time, error) {
	now := time.Now()
	exp := now.Add(i.accessTTL)
	jti, err := newJTI()
	if err != nil {
		return "", "", time.Time{}, err
	}

	c := claims{
		Role: string(role),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.issuer,
			Audience:  jwt.ClaimStrings{i.audience},
			Subject:   userID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	token.Header["kid"] = i.keys.KID

	signed, err := token.SignedString(i.keys.PrivateKey)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return signed, jti, exp, nil
}

func (i *EdDSAIssuer) ValidateAccessToken(tokenStr string) (*out.Claims, error) {
	var c claims
	parsed, err := jwt.ParseWithClaims(tokenStr, &c, func(t *jwt.Token) (any, error) {
		// Pin the algorithm explicitly; WithValidMethods below is the
		// primary guard but this keeps the key func itself alg-aware.
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return i.keys.PublicKey, nil
	},
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(i.issuer),
		jwt.WithAudience(i.audience),
		jwt.WithLeeway(clockSkew),
	)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	if !parsed.Valid {
		return nil, domain.ErrInvalidToken
	}

	return &out.Claims{
		Subject:  c.Subject,
		Role:     c.Role,
		JTI:      c.ID,
		IssuedAt: c.IssuedAt.Time,
		Expiry:   c.ExpiresAt.Time,
	}, nil
}
