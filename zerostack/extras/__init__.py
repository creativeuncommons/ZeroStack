"""
ZeroStack Optional `[enterprise]` Extras
========================================
Real production implementations requiring `pip install "creativeuncommons-zerostack[enterprise]"`:
- `JWKSExternalVerifier` (`RS256`/`ES256` verification w/ pinned JWKS cache & rotation)
- `AESGCMBYOKProvider` (256-bit authenticated AES-GCM envelope encryption + KMS adapter hook)

Core ZeroStack packages NEVER import from `zerostack.extras` unconditionally,
preserving 100% Python Standard Library (`dependencies = []`) core compliance.
"""
