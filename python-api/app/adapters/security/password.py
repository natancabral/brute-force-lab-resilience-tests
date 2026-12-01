"""Argon2id password hashing via argon2-cffi, implementing the
PasswordHasher port. Mirrors golang-api's Argon2idHasher
(adapter/out/security/password.go) and java-api's Argon2PasswordHasherAdapter.

Verify() uses argon2-cffi's own constant-time comparison internally
(PasswordHasher.verify raises on mismatch rather than returning a boolean, so
we catch VerificationError) - there is no early-exit string compare here.
A fixed dummy hash is precomputed once so Verify() takes comparable time when
the user doesn't exist, defeating user-enumeration timing attacks.
"""

from __future__ import annotations

from argon2 import PasswordHasher as _Argon2PasswordHasher
from argon2 import exceptions as argon2_exceptions
from argon2.low_level import Type

from app.application.ports.out_ports import PasswordHasher


class Argon2idHasher(PasswordHasher):
    def __init__(
        self,
        time_cost: int = 3,
        memory_cost_kib: int = 64 * 1024,  # 64 MB
        parallelism: int = 2,
        hash_len: int = 32,
        salt_len: int = 16,
    ):
        self._ph = _Argon2PasswordHasher(
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=hash_len,
            salt_len=salt_len,
            type=Type.ID,
        )
        # Precompute a fixed dummy hash (stable password baked in at
        # construction time). It is never checked against a real secret - it
        # only exists so Verify() takes comparable time when the user does
        # not exist.
        self._dummy_hash = self._ph.hash("anti-enumeration-dummy-password")

    def hash(self, password: str) -> str:
        return self._ph.hash(password)

    def verify(self, password: str, encoded_hash: str) -> bool:
        try:
            self._ph.verify(encoded_hash, password)
            return True
        except argon2_exceptions.VerifyMismatchError:
            return False
        except argon2_exceptions.InvalidHashError:
            return False

    def dummy_hash(self) -> str:
        return self._dummy_hash
