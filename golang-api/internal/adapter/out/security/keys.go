package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// KeyPair holds the Ed25519 signing key plus a key id (kid) used in the JWT
// header to support future key rotation.
type KeyPair struct {
	KID        string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
}

// LoadOrGenerateKeyPair loads an Ed25519 key pair from dir, generating and
// persisting one (0600 permissions) on first boot if absent, per
// docs/CONTRACT.md.
func LoadOrGenerateKeyPair(dir string) (*KeyPair, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create keys dir: %w", err)
	}

	privPath := filepath.Join(dir, "ed25519.key")
	pubPath := filepath.Join(dir, "ed25519.pub")
	kidPath := filepath.Join(dir, "kid.txt")

	if _, err := os.Stat(privPath); err == nil {
		privHex, err := os.ReadFile(privPath)
		if err != nil {
			return nil, err
		}
		privBytes, err := hex.DecodeString(string(privHex))
		if err != nil {
			return nil, fmt.Errorf("decode private key: %w", err)
		}
		priv := ed25519.PrivateKey(privBytes)

		kidBytes, err := os.ReadFile(kidPath)
		if err != nil {
			return nil, err
		}

		return &KeyPair{
			KID:        string(kidBytes),
			PrivateKey: priv,
			PublicKey:  priv.Public().(ed25519.PublicKey),
		}, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	kidRaw := make([]byte, 8)
	if _, err := rand.Read(kidRaw); err != nil {
		return nil, err
	}
	kid := hex.EncodeToString(kidRaw)

	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)), 0o600); err != nil {
		return nil, fmt.Errorf("write private key: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)), 0o600); err != nil {
		return nil, fmt.Errorf("write public key: %w", err)
	}
	if err := os.WriteFile(kidPath, []byte(kid), 0o600); err != nil {
		return nil, fmt.Errorf("write kid: %w", err)
	}

	return &KeyPair{KID: kid, PrivateKey: priv, PublicKey: pub}, nil
}
