"""Ed25519 keypair generation/loading, persisted to <data_dir>/keys/ with
0600 permissions on first boot, per docs-and-reports/CONTRACT.md. Mirrors golang-api's
adapter/out/security/keys.go.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)


@dataclass
class KeyPair:
    kid: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    # PEM-encoded forms, as PyJWT's jwt.encode/decode accept PEM bytes
    # directly for EdDSA (no raw-bytes support in PyJWT's API).
    private_pem: bytes
    public_pem: bytes


def load_or_generate_keypair(key_dir: str | Path) -> KeyPair:
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(key_dir, 0o700)
    except OSError:
        pass

    priv_path = key_dir / "ed25519_private.pem"
    pub_path = key_dir / "ed25519_public.pem"
    kid_path = key_dir / "kid.txt"

    if priv_path.exists():
        private_pem = priv_path.read_bytes()
        public_pem = pub_path.read_bytes()
        kid = kid_path.read_text().strip()
        private_key = load_pem_private_key(private_pem, password=None)
        public_key = load_pem_public_key(public_pem)
        assert isinstance(private_key, Ed25519PrivateKey)
        assert isinstance(public_key, Ed25519PublicKey)
        return KeyPair(kid=kid, private_key=private_key, public_key=public_key,
                        private_pem=private_pem, public_pem=public_pem)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    kid = secrets.token_hex(8)

    private_pem = private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    public_pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    priv_path.write_bytes(private_pem)
    pub_path.write_bytes(public_pem)
    kid_path.write_text(kid)

    for p in (priv_path, pub_path, kid_path):
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass

    return KeyPair(kid=kid, private_key=private_key, public_key=public_key,
                    private_pem=private_pem, public_pem=public_pem)
