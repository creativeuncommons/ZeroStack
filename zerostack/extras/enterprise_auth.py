"""
ZeroStack `[enterprise]` — Okta & Microsoft Entra ID JWKS External Verifier
===========================================================================
Implements `zeromcp_identity.ExternalVerifierHook` for `RS256` and `ES256` JWTs
using `cryptography` (from optional `creativeuncommons-zerostack[enterprise]` extra).

Features:
- Fetches JWKS over `PinnedEgressHTTPAdapter` when supplied (zero unpinned egress)
- Thread-safe TTL cache + rate-limited refresh on unknown `kid` rotation
- Stale-cache grace window during brief IdP outages
- Entra ID `_claim_names.groups` overage detection helper
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.request
from typing import Any, Callable, Dict, Mapping, Optional, Tuple


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode((val + pad).encode("ascii"))


def has_entra_group_overage(claims: Mapping[str, Any]) -> bool:
    """Return True when a Microsoft Entra ID token indicates groups overage."""
    cn = claims.get("_claim_names")
    if isinstance(cn, Mapping) and "groups" in cn:
        return True
    if claims.get("hasgroups") is True and "groups" not in claims:
        return True
    return False


class JWKSExternalVerifier:
    """Production RS256/ES256 JWKS verifier conforming to `ExternalVerifierHook`."""

    def __init__(
        self,
        *,
        jwks_url: Optional[str] = None,
        static_jwks: Optional[Mapping[str, Any]] = None,
        egress_adapter: Optional[Any] = None,
        fetcher: Optional[Callable[[str], Dict[str, Any]]] = None,
        cache_ttl_s: float = 3600.0,
        refresh_min_interval_s: float = 30.0,
        stale_grace_s: float = 86400.0,
        clock: Optional[Callable[[], float]] = None,
    ):
        if not jwks_url and static_jwks is None and fetcher is None:
            raise ValueError("Provide jwks_url, static_jwks, or custom fetcher")
        self._jwks_url = jwks_url
        self._static_jwks = dict(static_jwks) if static_jwks is not None else None
        self._egress = egress_adapter
        self._fetcher = fetcher
        self._cache_ttl_s = float(cache_ttl_s)
        self._refresh_min_interval_s = float(refresh_min_interval_s)
        self._stale_grace_s = float(stale_grace_s)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._keys_by_kid: Dict[str, Mapping[str, Any]] = {}
        self._fetched_at: float = 0.0
        self._last_refresh_attempt: float = 0.0
        if self._static_jwks is not None:
            self._index_jwks(self._static_jwks, self._clock())

    def _index_jwks(self, jwks: Mapping[str, Any], now: float) -> None:
        indexed: Dict[str, Mapping[str, Any]] = {}
        for k in jwks.get("keys") or []:
            if not isinstance(k, Mapping) or not k.get("kid"):
                continue
            use = k.get("use")
            if use is not None and str(use) != "sig":
                continue
            indexed[str(k["kid"])] = k
        if indexed:
            self._keys_by_kid = indexed
            self._fetched_at = now

    def _fetch_jwks(self) -> Dict[str, Any]:
        if self._fetcher is not None:
            return self._fetcher(self._jwks_url or "")
        assert self._jwks_url is not None
        if self._egress is not None:
            resp = self._egress.request("GET", self._jwks_url, headers={"Accept": "application/json"})
            if resp.status != 200:
                raise RuntimeError(f"JWKS fetch HTTP {resp.status}")
            return json.loads(resp.body.decode("utf-8"))
        req = urllib.request.Request(self._jwks_url, headers={"Accept": "application/json"}, method="GET")
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return json.loads(resp.read(1024 * 1024).decode("utf-8"))

    def _get_jwk(self, kid: Optional[str]) -> Optional[Mapping[str, Any]]:
        now = self._clock()
        with self._lock:
            if self._static_jwks is not None:
                return self._keys_by_kid.get(kid) if kid else (next(iter(self._keys_by_kid.values()), None))
            expired = (now - self._fetched_at) >= self._cache_ttl_s
            need_unknown = bool(kid and kid not in self._keys_by_kid)
            can_attempt = (now - self._last_refresh_attempt) >= self._refresh_min_interval_s
            if (expired or need_unknown or not self._keys_by_kid) and can_attempt:
                self._last_refresh_attempt = now
                try:
                    jwks = self._fetch_jwks()
                    self._index_jwks(jwks, now)
                except Exception:
                    # Stale-cache grace window during transient IdP outage
                    if not self._keys_by_kid or (now - self._fetched_at) > self._stale_grace_s:
                        return None
            # Enforce stale_grace_s fail-closed on EVERY request, including during refresh_min_interval_s cooldown
            if not self._keys_by_kid or (now - self._fetched_at) > self._stale_grace_s:
                return None
            if kid:
                return self._keys_by_kid.get(kid)
            return next(iter(self._keys_by_kid.values()), None) if len(self._keys_by_kid) == 1 else None

    def _jwk_to_public_key(self, jwk: Mapping[str, Any]) -> Any:
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        kty = jwk.get("kty")
        if kty == "RSA":
            n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
            e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC" and jwk.get("crv") == "P-256":
            x = int.from_bytes(_b64url_decode(str(jwk["x"])), "big")
            y = int.from_bytes(_b64url_decode(str(jwk["y"])), "big")
            return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        raise ValueError(f"Unsupported JWK kty/crv: {kty!r}/{jwk.get('crv')!r}")

    def verify(
        self,
        header: Dict[str, Any],
        signing_input: bytes,
        signature: bytes,
        issuer: Any,
    ) -> bool:
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec, padding
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        except ImportError as exc:
            raise RuntimeError(
                "JWKSExternalVerifier requires `pip install 'creativeuncommons-zerostack[enterprise]'` (cryptography)"
            ) from exc

        alg = str(header.get("alg") or "")
        if alg not in ("RS256", "ES256"):
            return False
        kid = header.get("kid")
        jwk = self._get_jwk(str(kid) if kid else None)
        if jwk is None:
            return False
        jwk_alg = jwk.get("alg")
        if jwk_alg is not None and str(jwk_alg) != alg:
            return False
        try:
            pub = self._jwk_to_public_key(jwk)
            if alg == "RS256":
                if not isinstance(pub, object) or not hasattr(pub, "verify"):
                    return False
                pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
                return True
            if alg == "ES256":
                # JOSE ES256 signatures are raw 64-byte R || S -> convert to ASN.1 DER
                if len(signature) != 64:
                    return False
                r = int.from_bytes(signature[:32], "big")
                s = int.from_bytes(signature[32:], "big")
                der_sig = encode_dss_signature(r, s)
                pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
                return True
        except Exception:
            return False
        return False


__all__ = ["JWKSExternalVerifier", "has_entra_group_overage"]
