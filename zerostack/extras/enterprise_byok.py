"""
ZeroStack `[enterprise]` — AES-256-GCM BYOK Envelope Encryption Provider
========================================================================
Implements `zerostack.byok.BYOKKeyProvider` using `cryptography`'s AES-256-GCM
AEAD cipher (`creativeuncommons-zerostack[enterprise]`), supporting active key
rotation via `keys_by_id` and an optional external KMS wrap/unwrap hook.
"""

from __future__ import annotations

import os
from typing import Callable, Dict, Mapping, Optional, Tuple


class AESGCMBYOKProvider:
    """Real 256-bit AES-GCM BYOK provider implementing `BYOKKeyProvider`."""

    algorithm = "AES-256-GCM"

    def __init__(
        self,
        keys_by_id: Mapping[str, bytes],
        *,
        active_key_id: str,
        kms_wrap_fn: Optional[Callable[[str, bytes], bytes]] = None,
        kms_unwrap_fn: Optional[Callable[[str, bytes], bytes]] = None,
    ):
        if active_key_id not in keys_by_id:
            raise ValueError(f"active_key_id {active_key_id!r} missing from keys_by_id")
        for kid, raw in keys_by_id.items():
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
                raise ValueError(f"BYOK key {kid!r} must be exactly 32 bytes (256-bit)")
        self._keys: Dict[str, bytes] = {str(k): bytes(v) for k, v in keys_by_id.items()}
        self._active_key_id = str(active_key_id)
        self._kms_wrap_fn = kms_wrap_fn
        self._kms_unwrap_fn = kms_unwrap_fn

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    @classmethod
    def from_env(cls, env_var: str = "ZEROSTACK_BYOK_KEY_HEX", *, key_id: str = "env-k1") -> "AESGCMBYOKProvider":
        raw_hex = os.environ.get(env_var, "").strip()
        if not raw_hex:
            raise ValueError(f"Environment variable {env_var!r} is required for AESGCMBYOKProvider")
        key_bytes = bytes.fromhex(raw_hex)
        return cls({key_id: key_bytes}, active_key_id=key_id)

    def rotate_key(self, new_key_id: str, new_key_bytes: bytes) -> None:
        if len(new_key_bytes) != 32:
            raise ValueError("New BYOK key must be exactly 32 bytes")
        self._keys[str(new_key_id)] = bytes(new_key_bytes)
        self._active_key_id = str(new_key_id)

    def encrypt(self, plaintext: bytes, aad: bytes) -> Tuple[str, bytes, bytes]:
        """Return `(key_id, nonce_12b, ciphertext_and_tag)`."""
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise RuntimeError(
                "AESGCMBYOKProvider requires `pip install 'creativeuncommons-zerostack[enterprise]'` (cryptography)"
            ) from exc
        nonce = os.urandom(12)
        aes = AESGCM(self._keys[self._active_key_id])
        ct = aes.encrypt(nonce, plaintext, aad)
        return self._active_key_id, nonce, ct

    def decrypt(self, key_id: str, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise RuntimeError(
                "AESGCMBYOKProvider requires `pip install 'creativeuncommons-zerostack[enterprise]'` (cryptography)"
            ) from exc
        key = self._keys.get(key_id)
        if key is None:
            raise KeyError(f"Unknown BYOK key_id: {key_id!r}")
        return AESGCM(key).decrypt(nonce, ciphertext, aad)


__all__ = ["AESGCMBYOKProvider"]
