// Package security implements the out.PasswordHasher and out.TokenIssuer
// ports: Argon2id password hashing and EdDSA (Ed25519) JWT access tokens.
package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2idHasher implements out.PasswordHasher using Argon2id with tunable
// parameters. Encoded hash format follows the common Argon2 reference
// encoding: $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>
type Argon2idHasher struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen uint32

	dummyHash string
}

func NewArgon2idHasher() *Argon2idHasher {
	h := &Argon2idHasher{
		Memory:  64 * 1024, // 64 MB
		Time:    3,
		Threads: 2,
		KeyLen:  32,
		SaltLen: 16,
	}
	// Precompute a fixed dummy hash (stable salt baked at build time is
	// fine here since it is never checked against a real secret — it only
	// exists to make the Verify() code path take comparable time when the
	// user does not exist, defeating user-enumeration timing attacks).
	h.dummyHash, _ = h.hashWithSalt("anti-enumeration-dummy-password", make([]byte, h.SaltLen))
	return h
}

func (h *Argon2idHasher) hashWithSalt(password string, salt []byte) (string, error) {
	key := argon2.IDKey([]byte(password), salt, h.Time, h.Memory, h.Threads, h.KeyLen)
	encoded := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		h.Memory, h.Time, h.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	return encoded, nil
}

func (h *Argon2idHasher) Hash(password string) (string, error) {
	salt := make([]byte, h.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return h.hashWithSalt(password, salt)
}

func (h *Argon2idHasher) Verify(password, encodedHash string) bool {
	params, salt, key, err := decodeArgon2Hash(encodedHash)
	if err != nil {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, params.time, params.memory, params.threads, uint32(len(key)))
	return subtle.ConstantTimeCompare(computed, key) == 1
}

func (h *Argon2idHasher) DummyHash() string {
	return h.dummyHash
}

type argon2Params struct {
	memory  uint32
	time    uint32
	threads uint8
}

func decodeArgon2Hash(encoded string) (argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	// ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<hash>"]
	if len(parts) != 6 || parts[1] != "argon2id" {
		return argon2Params{}, nil, nil, fmt.Errorf("invalid hash format")
	}
	var p argon2Params
	var m, t uint32
	var pr uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &pr); err != nil {
		return argon2Params{}, nil, nil, err
	}
	p.memory, p.time, p.threads = m, t, pr

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return argon2Params{}, nil, nil, err
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return argon2Params{}, nil, nil, err
	}
	return p, salt, key, nil
}
