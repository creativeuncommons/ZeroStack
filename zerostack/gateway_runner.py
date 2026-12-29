#!/usr/bin/env python3
"""
ZeroStack v2.1 — Turnkey Gateway Runner (`zerostack gateway serve`)
===================================================================
Pure Python standard-library loader that validates a `zerostack init` config dir,
enforces loopback/UDS defaults (or authenticated `--bind-container`), rejects
unresolved `${ENV_VAR}` placeholders, and wires ALL production controls end-to-end:
- `TokenValidator` loaded from `identity_profile.json` + `ZEROMCP_AUTH_SECRET` (HS256)
  and/or optional `[enterprise]` `JWKSExternalVerifier` (Okta/Entra RS256/ES256)
- `route_account_resolver` & `identity_disclosure_authorizer` (authenticated unmasking)
- Model-aware `_route_selector` honoring `models.json` logical aliases
- BOTH non-streaming `upstream_transport` AND incremental `stream_transport`
  (`PinnedEgressHTTPAdapter.request_stream`, native OpenAI/Anthropic/Azure/Bedrock SigV4/Vertex OAuth2)
- Fail-closed `BudgetLedgerV2` (SQLite WAL **or** pooled `PostgresBudgetBackend` via
  `ZEROSTACK_POSTGRES_DSN`) with real token-cost reserve/settle (never `len(events)`)
- Explicit retention attestation timestamps (no self-renewing `now_ms` on restart)
- Optional `ZeroGuardEngine` (`policy.json`), `KillswitchClient`, and `OutboxOTLPRelay`
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ecosystem_loader import zeroleak, hypergate, zeroguard  # noqa: E402
from retention_policy import RetentionAttestation, RetentionPolicy  # noqa: E402
from egress_policy import EgressError, EgressPolicy, EgressRedirectError, EgressRule, PinnedEgressHTTPAdapter  # noqa: E402
from gateway_v2 import (  # noqa: E402
    GatewayV2Dispatcher,
    PrivateGatewayV2Server,
    UpstreamAttemptResult,
    make_pinned_sse_stream_transport,
    parse_json_strict,
)
from cloud_auth import AWSCredentialsProvider, CloudAuthError, VertexOAuthTokenProvider, build_provider_auth_headers  # noqa: E402
from budget_v2 import BudgetLedgerV2, PostgresBudgetBackend  # noqa: E402
from zeroleak_v2 import ThreeRepMasker, UNICODE_VERSION_EXPECTED  # noqa: E402

_ENV_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

_DEFAULT_PROVIDER_URLS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "openai_responses": "https://api.openai.com/v1/responses",
    "anthropic": "https://api.anthropic.com/v1/messages",
}
_DEFAULT_PRICING = {
    "input": 1000,   # micro-USD per 1k input tokens
    "output": 3000,  # micro-USD per 1k output tokens
}


@dataclass(frozen=True)
class GatewayServeValidationResult:
    ready: bool
    config_dir: str
    host: str
    port: int
    unix_socket: Optional[str]
    routes_loaded: int
    egress_rules_loaded: int
    sse_enabled: bool
    budget_enabled: bool
    unresolved_env_vars: Tuple[str, ...]
    errors: Tuple[str, ...]
    warnings: Tuple[str, ...]
    auth_enabled: bool = False
    postgres_enabled: bool = False
    otlp_relay_enabled: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ready": self.ready,
            "config_dir": self.config_dir,
            "host": self.host,
            "port": self.port,
            "unix_socket": self.unix_socket,
            "routes_loaded": self.routes_loaded,
            "egress_rules_loaded": self.egress_rules_loaded,
            "sse_enabled": self.sse_enabled,
            "budget_enabled": self.budget_enabled,
            "auth_enabled": self.auth_enabled,
            "postgres_enabled": self.postgres_enabled,
            "otlp_relay_enabled": self.otlp_relay_enabled,
            "unresolved_env_vars": list(self.unresolved_env_vars),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def is_loopback_host(host: str) -> bool:
    if type(host) is not str or not host.strip():
        return False
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def normalize_bind_host(host: str) -> str:
    h = (host or "").strip()
    return "127.0.0.1" if h.lower() == "localhost" else h


def resolve_env_placeholders(obj: Any, env: Mapping[str, str]) -> Tuple[Any, List[str]]:
    missing: List[str] = []

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            def _sub(match: re.Match[str]) -> str:
                name = match.group(1)
                if name in env and env[name] != "":
                    return str(env[name])
                if name not in missing:
                    missing.append(name)
                return match.group(0)
            return _ENV_PLACEHOLDER_RE.sub(_sub, val)
        if isinstance(val, list):
            return [_walk(x) for x in val]
        if isinstance(val, dict):
            return {k: _walk(v) for k, v in val.items()}
        return val

    return _walk(obj), missing


def estimate_request_micro_usd(
    body: Mapping[str, Any],
    pricing: Mapping[str, int],
    *,
    default_max_output_tokens: int = 16384,
) -> int:
    """Estimate a conservative micro-USD reservation ceiling across all supported protocols."""
    serialized = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
    raw_bytes = len(serialized.encode("utf-8"))
    est_in_tokens = max(1, (raw_bytes + 1) // 2)
    raw_max_out: Any = (
        body.get("max_tokens")
        or body.get("max_completion_tokens")
        or body.get("max_output_tokens")
    )
    if raw_max_out is None and isinstance(body.get("inferenceConfig"), Mapping):
        raw_max_out = body["inferenceConfig"].get("maxTokens")
    for gc_key, mo_key in (("generationConfig", "maxOutputTokens"), ("generation_config", "max_output_tokens")):
        if raw_max_out is None and isinstance(body.get(gc_key), Mapping):
            raw_max_out = body[gc_key].get(mo_key)
    if raw_max_out is None or isinstance(raw_max_out, bool):
        est_out_tokens = max(1, int(default_max_output_tokens))
    else:
        try:
            parsed_max_out = int(raw_max_out)
            est_out_tokens = max(1, min(parsed_max_out, 131072)) if parsed_max_out > 0 else max(1, int(default_max_output_tokens))
        except (TypeError, ValueError):
            est_out_tokens = max(1, int(default_max_output_tokens))
    thinking = body.get("thinking")
    if isinstance(thinking, Mapping):
        tb = thinking.get("budget_tokens")
        if type(tb) is int and tb > est_out_tokens:
            est_out_tokens = min(tb, 131072)
    cand_n = body.get("n")
    if type(cand_n) is not int or cand_n < 1:
        cand_n = 1
        for gc_key in ("generationConfig", "generation_config"):
            gen_cfg = body.get(gc_key)
            if isinstance(gen_cfg, Mapping):
                c_raw = gen_cfg.get("candidateCount")
                if c_raw is None:
                    c_raw = gen_cfg.get("candidate_count")
                if type(c_raw) is int and c_raw >= 1:
                    cand_n = max(cand_n, c_raw)
                elif type(c_raw) is str and c_raw.isascii() and c_raw.isdigit() and int(c_raw) >= 1:
                    cand_n = max(cand_n, int(c_raw))
    est_out_tokens *= min(cand_n, 16)
    in_rate = max(1, int(pricing.get("input", _DEFAULT_PRICING["input"])))
    if '"cache_control"' in serialized or '"cachePoint"' in serialized:
        in_rate = max(in_rate * 2, int(pricing.get("cache_write", in_rate * 2)))
    out_rate = max(1, int(pricing.get("output", _DEFAULT_PRICING["output"])))
    cost = ((est_in_tokens * in_rate) + (est_out_tokens * out_rate) + 999) // 1000
    return max(1, cost)


def compute_usage_micro_usd(
    payload_or_events: Any,
    pricing: Mapping[str, int],
    *,
    fallback_micro_usd: int = 1,
) -> int:
    """Extract real billed token usage (incl. cache write/read & Vertex thinking tokens) into integer micro-USD."""
    in_tok = 0
    out_tok = 0
    cache_write_tok = 0
    cache_read_tok = 0
    saw_terminal = False
    saw_anthropic_start = False
    saw_anthropic_terminal = False

    def _check_terminal(ev: Mapping[str, Any]) -> None:
        nonlocal saw_terminal, saw_anthropic_start, saw_anthropic_terminal
        ev_type = ev.get("type")
        if ev_type == "message_start":
            saw_anthropic_start = True
        elif ev_type in ("message_delta", "message_stop"):
            saw_anthropic_terminal = True
        if ev_type in ("message_stop", "response.completed", "messageStop"):
            saw_terminal = True
            return
        if ev.get("finish_reason") or ev.get("finishReason") or ev.get("stop_reason") or ev.get("stopReason"):
            saw_terminal = True
            return
        for lk in ("choices", "candidates"):
            seq = ev.get(lk)
            if isinstance(seq, (list, tuple)):
                for item in seq:
                    if isinstance(item, Mapping) and (item.get("finish_reason") or item.get("finishReason")):
                        saw_terminal = True
                        return
        for mk in ("delta", "message"):
            sub = ev.get(mk)
            if isinstance(sub, Mapping) and (sub.get("stop_reason") or sub.get("stopReason")):
                saw_terminal = True
                return

    def _accumulate(usage: Mapping[str, Any]) -> None:
        nonlocal in_tok, out_tok, cache_write_tok, cache_read_tok
        in_tok = max(
            in_tok,
            int(usage.get("prompt_tokens") or usage.get("input_tokens") or usage.get("inputTokens") or usage.get("promptTokenCount") or 0),
        )
        base_out = int(usage.get("completion_tokens") or usage.get("output_tokens") or usage.get("outputTokens") or usage.get("candidatesTokenCount") or 0)
        thoughts = int(usage.get("thoughtsTokenCount") or 0)
        out_tok = max(out_tok, base_out + thoughts)
        cache_write_tok = max(
            cache_write_tok,
            int(usage.get("cache_creation_input_tokens") or usage.get("cacheWriteInputTokens") or 0),
        )
        cache_read_tok = max(
            cache_read_tok,
            int(usage.get("cache_read_input_tokens") or usage.get("cacheReadInputTokens") or usage.get("cachedContentTokenCount") or 0),
        )

    if isinstance(payload_or_events, Mapping):
        usage = payload_or_events.get("usage") or payload_or_events.get("usageMetadata") or {}
        if isinstance(usage, Mapping):
            _accumulate(usage)
    elif isinstance(payload_or_events, (list, tuple)):
        for ev in payload_or_events:
            if not isinstance(ev, Mapping):
                continue
            _check_terminal(ev)
            usage = (
                ev.get("usage")
                or ev.get("usageMetadata")
                or (ev.get("response") if isinstance(ev.get("response"), Mapping) else {}).get("usage")
                or (ev.get("message") if isinstance(ev.get("message"), Mapping) else {}).get("usage")
                or (ev.get("metadata") if isinstance(ev.get("metadata"), Mapping) else {}).get("usage")
            )
            if isinstance(usage, Mapping):
                _accumulate(usage)

    if in_tok == 0 and out_tok == 0 and cache_write_tok == 0 and cache_read_tok == 0:
        return max(1, int(fallback_micro_usd))
    # Interrupted Anthropic stream after message_start (even with small nonzero output_tokens)
    # without message_delta/message_stop falls back to the full reserved ceiling.
    if isinstance(payload_or_events, (list, tuple)) and saw_anthropic_start and not saw_anthropic_terminal:
        return max(1, int(fallback_micro_usd))
    # Interrupted stream carrying only early input tokens without output tokens or a terminal
    # stop event falls back to the full reserved ceiling.
    if isinstance(payload_or_events, (list, tuple)) and out_tok == 0 and not saw_terminal:
        return max(1, int(fallback_micro_usd))
    in_rate = max(1, int(pricing.get("input", _DEFAULT_PRICING["input"])))
    out_rate = max(1, int(pricing.get("output", _DEFAULT_PRICING["output"])))
    # Conservative defaults if provider cache rates are not explicitly configured:
    # 2x input rate covers Anthropic 1-hr cache writes & Bedrock cache writes; 1x covers reads.
    cache_write_rate = max(1, int(pricing.get("cache_write", in_rate * 2)))
    cache_read_rate = max(1, int(pricing.get("cache_read", in_rate)))
    total_scaled = (
        (in_tok * in_rate)
        + (cache_write_tok * cache_write_rate)
        + (cache_read_tok * cache_read_rate)
        + (out_tok * out_rate)
    )
    return max(1, (total_scaled + 999) // 1000)


class OutboxOTLPRelay:
    """Background daemon shipping `AuditOutboxV2` PENDING events to `OTLPHTTPExporterV2`."""

    def __init__(self, outbox: Any, exporter: Any, *, poll_interval_s: float = 2.0, batch_size: int = 50):
        self._outbox = outbox
        self._exporter = exporter
        self._poll_interval_s = float(poll_interval_s)
        self._batch_size = int(batch_size)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.shipped_count = 0
        self.failed_count = 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="zerostack-otlp-relay", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
            self._thread = None

    def flush_once(self) -> int:
        # Prefer real AuditOutboxV2 contract: claim_pending_outbox() -> List[AuditEventRecord]
        # + record_export_outcome(event_ids, disposition, claim_token=..., error=...).
        if hasattr(self._outbox, "claim_pending_outbox"):
            claimed = self._outbox.claim_pending_outbox(limit=self._batch_size)
            if not claimed:
                return 0
            serialized: List[Dict[str, Any]] = []
            event_ids: List[str] = []
            claim_tokens: List[Optional[str]] = []
            for rec in claimed:
                if isinstance(rec, Mapping):
                    d = dict(rec)
                else:
                    ev_cls = getattr(rec, "event_class", "")
                    d = {
                        "seq_no": int(getattr(rec, "seq_no", 0)),
                        "event_id": str(getattr(rec, "event_id", "")),
                        "tenant_id": str(getattr(rec, "tenant_id", "")),
                        "event_class": getattr(ev_cls, "value", str(ev_cls)),
                        "event_type": str(getattr(rec, "event_type", "")),
                        "actor_principal": str(getattr(rec, "actor_principal", "")),
                        "occurred_at_ms": int(getattr(rec, "occurred_at_ms", 0)),
                        "salted_payload_digest": str(getattr(rec, "salted_payload_digest", "")),
                        "prev_hash": str(getattr(rec, "prev_hash", "")),
                        "event_hash": str(getattr(rec, "event_hash", "")),
                    }
                    ct = getattr(rec, "claim_token", None)
                if not isinstance(rec, Mapping):
                    claim_tokens.append(str(ct) if ct is not None else None)
                else:
                    ct_m = rec.get("claim_token")
                    claim_tokens.append(str(ct_m) if ct_m is not None else None)
                if d.get("event_id"):
                    event_ids.append(str(d["event_id"]))
                serialized.append(d)

            res = self._exporter.export_logs(serialized) if hasattr(self._exporter, "export_logs") else None
            # NEVER evaluate bool(OTLPExportResult) — dataclass instances are always truthy!
            disp_raw = getattr(res, "disposition", None) if res is not None else None
            if disp_raw is None:
                # Legacy boolean exporter fallback
                is_exported = bool(res)
                disp_str = "EXPORTED" if is_exported else "RETRYABLE"
                err_msg = "" if is_exported else "export_logs returned falsy"
            else:
                disp_str = str(getattr(disp_raw, "value", disp_raw))
                is_exported = (disp_str == "EXPORTED")
                err_msg = str(getattr(res, "error_message", "") or "")

            if hasattr(self._outbox, "record_export_outcome") and event_ids:
                # Group by claim_token so per-row leases match exactly
                by_token: Dict[Optional[str], List[str]] = {}
                for eid, tok in zip(event_ids, claim_tokens):
                    by_token.setdefault(tok, []).append(eid)
                for tok, ids in by_token.items():
                    self._outbox.record_export_outcome(ids, disp_str, claim_token=tok, error=err_msg)

            if is_exported:
                self.shipped_count += len(serialized)
                return len(serialized)
            self.failed_count += len(serialized)
            return 0

        # Legacy mock fallback (claim_pending_batch / mark_delivered)
        claimed = self._outbox.claim_pending_batch(limit=self._batch_size) if hasattr(self._outbox, "claim_pending_batch") else []
        if not claimed:
            return 0
        raw_res = self._exporter.export_logs(claimed) if hasattr(self._exporter, "export_logs") else False
        disp_raw = getattr(raw_res, "disposition", None)
        ok = (str(getattr(disp_raw, "value", disp_raw)) == "EXPORTED") if disp_raw is not None else bool(raw_res)
        if ok:
            self.shipped_count += len(claimed)
            if hasattr(self._outbox, "mark_delivered"):
                self._outbox.mark_delivered([r["event_id"] for r in claimed if isinstance(r, Mapping) and "event_id" in r])
            return len(claimed)
        self.failed_count += len(claimed)
        return 0

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.flush_once()
            except Exception:
                self.failed_count += 1
            self._stop.wait(self._poll_interval_s)


_MIN_KILLSWITCH_KEY_BYTES = 32


def _load_killswitch_envelopes(
    ks_dir_path: Path,
    ks_client: Any,
    *,
    fail_on_invalid: bool = True,
) -> Tuple[int, List[str]]:
    """Load sorted signed killswitch envelopes from disk, checking `ks_res.accepted` (never `applied`)."""
    loaded = 0
    warns: List[str] = []
    env_candidates: List[Path] = sorted(ks_dir_path.glob("*.envelope.json"))
    env_subdir = ks_dir_path / "envelopes"
    if env_subdir.is_dir():
        env_candidates.extend(sorted(env_subdir.glob("*.json")))
    ks_single = ks_dir_path / "killswitch.json"
    if ks_single.is_file():
        env_candidates.append(ks_single)
    for ep in env_candidates:
        try:
            raw_env = _load_json(ep)
        except Exception as exc:
            if fail_on_invalid:
                raise ValueError(f"Malformed killswitch envelope JSON {ep.name}: {exc}") from exc
            warns.append(f"Killswitch envelope {ep.name} unreadable: {exc}")
            continue
        if not {"envelope_version", "alg", "kid", "payload", "sig"}.issubset(raw_env.keys()):
            continue
        ks_res = ks_client.apply_envelope(raw_env, from_authority_heartbeat=True)
        if getattr(ks_res, "accepted", False):
            loaded += 1
        else:
            err_code = str(getattr(ks_res, "error_code", "") or "")
            reason = str(getattr(ks_res, "reason", "") or "")
            if err_code == "KILLSWITCH_STALE_GENERATION":
                continue
            if fail_on_invalid and err_code == "KILLSWITCH_ENVELOPE_INVALID":
                raise ValueError(f"Invalid killswitch envelope {ep.name}: {reason}")
            warns.append(f"Killswitch envelope {ep.name} rejected ({err_code}): {reason}")
    return loaded, warns


class KillswitchDirPoller:
    """Background daemon polling ZEROSTACK_KILLSWITCH_DIR so hot-dropped envelopes apply without restart."""

    def __init__(self, ks_dir: Union[str, Path], ks_client: Any, *, poll_interval_s: float = 1.0):
        self._dir = Path(ks_dir)
        self._client = ks_client
        self._poll_interval_s = max(0.05, float(poll_interval_s))
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="zerostack-killswitch-poller", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_s)
            self._thread = None

    def poll_once(self) -> int:
        cnt, _warns = _load_killswitch_envelopes(self._dir, self._client, fail_on_invalid=False)
        return cnt

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop.wait(self._poll_interval_s)


def _load_json(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path.name}")
    return data


def _build_token_validator(
    cfg_path: Path,
    env_map: Mapping[str, str],
    egress_adapter: Optional[PinnedEgressHTTPAdapter],
) -> Tuple[Optional[Any], List[str], List[str]]:
    """Load `identity_profile.json` and build a real `TokenValidator` (HS256 or JWKS)."""
    errors: List[str] = []
    warnings: List[str] = []
    id_file = cfg_path / "identity_profile.json"
    if not id_file.exists():
        # Fall back to env-only internal HS256 secret when explicitly provided
        secret = env_map.get("ZEROMCP_AUTH_SECRET", "")
        if len(secret.encode("utf-8")) >= 32:
            from zeromcp_identity import IssuerProfile, TokenValidator, TrustDomain
            prof = IssuerProfile(
                issuer="https://zeromcp.local",
                audience="zeromcp-runtime",
                tenant_id=env_map.get("TENANT_ID", "local"),
                trust_domain=TrustDomain.INTERNAL_ZEROMCP,
                pinned_algs=frozenset({"HS256"}),
                required_token_purpose="gateway_call",
                hs256_secret=secret.encode("utf-8"),
            )
            return TokenValidator(prof), errors, warnings
        return None, errors, warnings

    id_raw = _load_json(id_file)
    domains = id_raw.get("trust_domains") or {}
    from zeromcp_identity import IssuerProfile, TokenValidator, TrustDomain

    # Resolve external_idp and internal_zeromcp independently so unused template placeholders don't block HS256
    ext = domains.get("external_idp")
    if isinstance(ext, dict) and ext.get("jwks_url"):
        ext_res, ext_missing = resolve_env_placeholders(ext, env_map)
        if not ext_missing:
            try:
                from zerostack.extras.enterprise_auth import JWKSExternalVerifier
                verifier = JWKSExternalVerifier(
                    jwks_url=str(ext_res["jwks_url"]),
                    egress_adapter=egress_adapter,
                )
                prof = IssuerProfile(
                    issuer=str(ext_res["iss"]),
                    audience=str(ext_res["aud"]),
                    tenant_id=str(ext_res.get("tenant_id") or "default"),
                    trust_domain=TrustDomain.EXTERNAL_IDP,
                    pinned_algs=frozenset(ext_res.get("allowed_algs") or ("RS256", "ES256")),
                    require_delegated_user=bool(ext_res.get("require_delegated_user", False)),
                    absent_groups_means_empty=bool(id_raw.get("absent_groups_means_empty", False)),
                    require_oid=bool(ext_res.get("require_oid", "login.microsoftonline.com" in str(ext_res["iss"]))),
                    tenant_claim=str(ext_res.get("tenant_claim", "tid")),
                    jwks_url=str(ext_res["jwks_url"]),
                    external_verifier=verifier,
                )
                return TokenValidator(prof), errors, warnings
            except ImportError:
                warnings.append("external_idp JWKS configured, but `[enterprise]` extra (`cryptography`) not installed; trying internal_zeromcp.")
        else:
            warnings.append(f"Skipping unconfigured external_idp template (missing {', '.join(ext_missing)}); checking internal_zeromcp.")

    internal = domains.get("internal_zeromcp")
    if isinstance(internal, dict):
        int_res, int_missing = resolve_env_placeholders(internal, env_map)
        if int_missing:
            errors.append(f"Unresolved internal_zeromcp identity env var(s): {', '.join(int_missing)}")
            return None, errors, warnings
        sec_env = str(int_res.get("secret_env") or "ZEROMCP_AUTH_SECRET")
        secret = env_map.get(sec_env, "")
        if len(secret.encode("utf-8")) < 32:
            errors.append(f"Identity secret env var {sec_env!r} missing or shorter than 32 bytes")
            return None, errors, warnings
        prof = IssuerProfile(
            issuer=str(int_res.get("iss") or "https://zeromcp.local"),
            audience=str(int_res.get("aud") or "zeromcp-runtime"),
            tenant_id=str(int_res.get("tenant_id") or "default"),
            trust_domain=TrustDomain.INTERNAL_ZEROMCP,
            pinned_algs=frozenset({"HS256"}),
            absent_groups_means_empty=bool(id_raw.get("absent_groups_means_empty", False)),
            required_token_purpose=str(int_res.get("required_token_purpose") or "gateway_call"),
            hs256_secret=secret.encode("utf-8"),
        )
        return TokenValidator(prof), errors, warnings

    return None, errors, warnings


def _make_postgres_conn_factory(dsn: str) -> Callable[[], Any]:
    import importlib

    def _connect() -> Any:
        try:
            pg = importlib.import_module("psycopg")
            return pg.connect(dsn)
        except ImportError:
            pg2 = importlib.import_module("psycopg2")
            return pg2.connect(dsn)
    return _connect


def build_gateway_from_config_dir(
    config_dir: Union[str, Path],
    *,
    env: Optional[Mapping[str, str]] = None,
    host: str = "127.0.0.1",
    port: int = 8787,
    unix_socket: Optional[str] = None,
    budget_db: Optional[str] = None,
    allow_unbudgeted: bool = False,
    allow_unauth_loopback: bool = False,
    bind_container: bool = False,
    ca_bundle: Optional[str] = None,
    enable_sse: bool = True,
    validate_only: bool = False,
    token_validator: Optional[Any] = None,
    killswitch_client: Optional[Any] = None,
    otlp_exporter: Optional[Any] = None,
    audit_outbox: Optional[Any] = None,
) -> Tuple[Optional[GatewayV2Dispatcher], GatewayServeValidationResult]:
    """
    Validate a ZeroStack config directory and build a production-wired `GatewayV2Dispatcher`.
    Fails closed on non-loopback binds without `--bind-container` + auth, unresolved
    `${ENV_VAR}` placeholders, missing auth validators, missing budgets (unless
    `--allow-unbudgeted`), expired retention attestations, or empty route/egress configs.
    """
    cfg_path = Path(config_dir).resolve()
    env_map: Mapping[str, str] = os.environ if env is None else env
    errors: List[str] = []
    warnings: List[str] = []
    unresolved: List[str] = []

    norm_host = normalize_bind_host(host)
    if not unix_socket and not is_loopback_host(norm_host):
        if not bind_container:
            raise ValueError(
                f"Non-loopback gateway bind refused: {host!r} (use 127.0.0.1, ::1, localhost, --unix-socket, "
                "or --bind-container with authentication enabled)"
            )
        if allow_unauth_loopback:
            raise ValueError("Cannot combine --bind-container (non-loopback) with --allow-unauth-loopback")

    if not cfg_path.is_dir():
        errors.append(f"Config directory does not exist: {cfg_path}")
        return None, GatewayServeValidationResult(
            ready=False, config_dir=str(cfg_path), host=norm_host, port=port, unix_socket=unix_socket,
            routes_loaded=0, egress_rules_loaded=0, sse_enabled=enable_sse, budget_enabled=False,
            unresolved_env_vars=(), errors=tuple(errors), warnings=tuple(warnings),
        )

    ret_file = cfg_path / "retention_policy.json"
    if not ret_file.exists():
        errors.append("Missing required retention_policy.json (run `zerostack init --level 0+`)")
        return None, GatewayServeValidationResult(
            ready=False, config_dir=str(cfg_path), host=norm_host, port=port, unix_socket=unix_socket,
            routes_loaded=0, egress_rules_loaded=0, sse_enabled=enable_sse, budget_enabled=False,
            unresolved_env_vars=(), errors=tuple(errors), warnings=tuple(warnings),
        )

    ret_raw, ret_missing = resolve_env_placeholders(_load_json(ret_file), env_map)
    for m in ret_missing:
        if m not in unresolved:
            unresolved.append(m)

    # Load optional models.json aliases & per-model micro-USD pricing
    model_aliases: Dict[str, str] = {}
    model_pricing: Dict[str, Dict[str, int]] = {}
    models_file = cfg_path / "models.json"
    if models_file.exists():
        m_raw, _ = resolve_env_placeholders(_load_json(models_file), env_map)
        if isinstance(m_raw.get("aliases"), dict):
            model_aliases = {str(k): str(v) for k, v in m_raw["aliases"].items() if not str(v).startswith("${")}
        if isinstance(m_raw.get("pricing_micro_usd_per_1k"), dict):
            for mk, mv in m_raw["pricing_micro_usd_per_1k"].items():
                if isinstance(mv, dict):
                    p_entry: Dict[str, int] = {
                        "input": int(mv.get("input", _DEFAULT_PRICING["input"])),
                        "output": int(mv.get("output", _DEFAULT_PRICING["output"])),
                    }
                    for opt_k in ("cache_write", "cache_read"):
                        if opt_k in mv and mv[opt_k] is not None and not isinstance(mv[opt_k], bool):
                            p_entry[opt_k] = int(mv[opt_k])
                    model_pricing[str(mk)] = p_entry

    attestations: List[RetentionAttestation] = []
    route_urls: Dict[str, str] = {}
    route_accounts: Dict[str, str] = {}
    route_providers: Dict[str, str] = {}
    route_regions: Dict[str, str] = {}
    route_provider_env: Dict[str, str] = {}
    route_models: Dict[str, str] = {}
    route_protocols: Dict[str, str] = {}
    now_ms = int(time.time() * 1000)
    seven_days_ms = 7 * 24 * 60 * 60 * 1000

    for r in ret_raw.get("routes", []):
        if not isinstance(r, dict):
            continue
        rid = str(r.get("route_id") or "")
        proto = str(r.get("protocol") or "openai")
        provider = str(r.get("provider") or proto)
        model = str(r.get("model") or "")
        acct = str(r.get("account_or_project") or "")
        att_ref = str(r.get("zdr_contractual_attestation_ref") or "")
        region = str(r.get("region") or "us")
        endpoint = str(r.get("endpoint") or _DEFAULT_PROVIDER_URLS.get(proto, "/v1/chat/completions"))
        if endpoint.startswith("http"):
            # Legacy configs sometimes put full URL in endpoint; normalize safely
            from urllib.parse import urlsplit as _us
            url = endpoint
            endpoint = _us(endpoint).path or "/v1/chat/completions"
        else:
            url = str(r.get("upstream_url") or _DEFAULT_PROVIDER_URLS.get(proto, ""))
        if not rid or not model:
            errors.append(f"Route entry missing route_id or model: {r!r}")
            continue
        if not url:
            errors.append(f"Route {rid!r} missing upstream_url")
            continue
        key_env = str(
            r.get("api_key_env")
            or (
                "ANTHROPIC_API_KEY"
                if provider.lower() in ("anthropic", "claude")
                else "AZURE_OPENAI_API_KEY"
                if provider.lower().startswith("azure")
                else "AWS_ACCESS_KEY_ID"
                if "bedrock" in provider.lower()
                else "GOOGLE_OAUTH_ACCESS_TOKEN"
                if "vertex" in provider.lower()
                else "OPENAI_API_KEY"
            )
        )
        route_urls[rid] = url
        route_accounts[rid] = acct
        route_providers[rid] = provider
        route_regions[rid] = region
        route_provider_env[rid] = key_env
        route_models[rid] = model
        route_protocols[rid] = proto

        if not ret_missing:
            # NEVER self-renew attestation timestamps on restart!
            v_ms = r.get("verified_at_ms")
            e_ms = r.get("expires_at_ms")
            if type(v_ms) is not int or type(e_ms) is not int:
                errors.append(
                    f"Route {rid!r} missing explicit integer verified_at_ms / expires_at_ms in retention_policy.json"
                )
                continue
            if v_ms >= e_ms:
                errors.append(
                    f"Route {rid!r} has invalid retention window (verified_at_ms={v_ms} >= expires_at_ms={e_ms})"
                )
                continue
            if v_ms > now_ms + 300_000:
                errors.append(
                    f"Route {rid!r} verified_at_ms={v_ms} is in the future"
                )
                continue
            if e_ms <= now_ms:
                errors.append(f"Route {rid!r} retention attestation has expired (expires_at_ms={e_ms})")
                continue
            if not att_ref or att_ref.startswith("${") or att_ref.lower() in ("todo", "placeholder", "changeme", "replace-me"):
                errors.append(
                    f"Route {rid!r} requires a non-placeholder zdr_contractual_attestation_ref"
                )
                continue
            if (e_ms - now_ms) < seven_days_ms:
                warnings.append(f"Route {rid!r} retention attestation expires in < 7 days")
            attestations.append(
                RetentionAttestation(
                    route_id=rid,
                    provider=provider,
                    protocol=proto,
                    model=model,
                    account_or_project=acct,
                    region=region,
                    endpoint=endpoint,
                    zdr_contractual_attestation_ref=att_ref or None,
                    verified_at_ms=v_ms,
                    expires_at_ms=e_ms,
                    owner=str(r.get("owner") or "platform-security"),
                    feature_eligibility=frozenset(r.get("feature_eligibility") or ("chat_completions", "streaming")),
                )
            )

    if not route_urls:
        errors.append("retention_policy.json defines 0 routes")

    egress_rules: List[EgressRule] = []
    egress_ip_family = "any"
    egress_file = cfg_path / "egress_policy.json"
    if egress_file.exists():
        eg_raw, eg_missing = resolve_env_placeholders(_load_json(egress_file), env_map)
        for m in eg_missing:
            if m not in unresolved:
                unresolved.append(m)
        egress_ip_family = str(eg_raw.get("ip_family") or "any")
        if not eg_missing:
            for er in eg_raw.get("rules", []):
                if not isinstance(er, dict):
                    continue
                egress_rules.append(
                    EgressRule(
                        allowed_cidrs=tuple(er.get("allowed_cidrs") or ()),
                        allowed_hosts=tuple(er.get("allowed_hosts") or ()) or None,
                        allowed_ports=tuple(int(p) for p in (er.get("allowed_ports") or (443,))),
                        allow_http_plaintext=bool(er.get("allow_http_plaintext", False)),
                    )
                )
        if not egress_missing_check(eg_missing) and not egress_rules:
            errors.append("egress_policy.json contains 0 egress rules")
    else:
        warnings.append("No egress_policy.json found; outbound egress adapter will fail closed on empty rules unless added.")

    if unresolved:
        errors.append(f"Unresolved environment variable placeholder(s): {', '.join(unresolved)}")

    # Build egress policy + adapter early so JWKS verifier can pin egress too
    egress_policy = EgressPolicy(rules=tuple(egress_rules), ip_family=egress_ip_family) if egress_rules else EgressPolicy(rules=())
    egress_adapter = PinnedEgressHTTPAdapter(egress_policy, ca_bundle=ca_bundle)

    # Wire real authentication when required
    require_auth = not allow_unauth_loopback
    validator = token_validator
    if require_auth and validator is None:
        validator, id_errs, id_warns = _build_token_validator(cfg_path, env_map, egress_adapter)
        errors.extend(id_errs)
        warnings.extend(id_warns)
        if validator is None and not id_errs:
            errors.append(
                "Authentication required (default) but no identity_profile.json / ZEROMCP_AUTH_SECRET validator configured "
                "(pass --allow-unauth-loopback for unauthenticated local dev only)"
            )

    # Wire budget backend (fail closed unless --allow-unbudgeted explicitly passed)
    # Build safely URL-encoded DSN from raw env components when ZEROSTACK_POSTGRES_DSN is unset (Astra P1-04)
    pg_dsn = env_map.get("ZEROSTACK_POSTGRES_DSN", "").strip()
    if not pg_dsn and env_map.get("ZEROSTACK_POSTGRES_HOST", "").strip():
        pg_host = env_map["ZEROSTACK_POSTGRES_HOST"].strip()
        pg_port = env_map.get("ZEROSTACK_POSTGRES_PORT", "5432").strip() or "5432"
        pg_db = env_map.get("ZEROSTACK_POSTGRES_DB", "zerostack").strip() or "zerostack"
        pg_user = urllib.parse.quote(env_map.get("ZEROSTACK_POSTGRES_USER", "zerostack").strip(), safe="")
        pg_pass = urllib.parse.quote(env_map.get("ZEROSTACK_POSTGRES_PASSWORD", ""), safe="")
        pg_sslmode = env_map.get("ZEROSTACK_POSTGRES_SSLMODE", "").strip()
        pg_dsn = f"postgresql://{pg_user}:{pg_pass}@{pg_host}:{pg_port}/{urllib.parse.quote(pg_db, safe='')}"
        if pg_sslmode:
            pg_dsn += f"?sslmode={urllib.parse.quote(pg_sslmode, safe='')}"
    postgres_enabled = bool(pg_dsn)
    budget_enabled = bool(budget_db or pg_dsn)
    if not budget_enabled and not allow_unbudgeted:
        errors.append(
            "Budget enforcement required (provide --budget-db <sqlite_path>, set ZEROSTACK_POSTGRES_DSN, "
            "or explicitly pass --allow-unbudgeted)"
        )

    # Validate optional policy.json strictly (fail closed on corrupt or error-bearing policy file!)
    guard_engine = None
    policy_file = cfg_path / "policy.json"
    if policy_file.exists():
        try:
            loaded_rules, policy_diags = zeroguard.load_policy_file(policy_file)
            policy_errs = [d for d in (policy_diags or ()) if getattr(d, "severity", "") == "error"]
            if policy_errs:
                msgs = "; ".join(f"{getattr(d, 'code', 'E001')}: {getattr(d, 'message', d)}" for d in policy_errs)
                errors.append(f"Corrupt or invalid policy.json (failing closed): {msgs}")
            else:
                guard_engine = zeroguard.ZeroGuardEngine(rules=loaded_rules)
        except Exception as exc:
            errors.append(f"Corrupt or invalid policy.json (failing closed): {exc}")

    # Validate optional ZEROSTACK_OTLP_ENDPOINT early (non-loopback plaintext HTTP rejected)
    eff_otlp_exporter = otlp_exporter
    otlp_env_url = env_map.get("ZEROSTACK_OTLP_ENDPOINT", "").strip()
    if eff_otlp_exporter is None and otlp_env_url:
        try:
            from otlp_exporter_v2 import OTLPHTTPExporterV2
            eff_otlp_exporter = OTLPHTTPExporterV2(otlp_env_url, service_name="zerostack-gateway")
        except Exception as exc:
            errors.append(f"Invalid ZEROSTACK_OTLP_ENDPOINT {otlp_env_url!r}: {exc}")

    # Validate optional ZEROSTACK_KILLSWITCH_DIR keyring early (pure; creates NO SQLite file on validate_only)
    ks_dir_env = env_map.get("ZEROSTACK_KILLSWITCH_DIR", "").strip()
    ks_keyring: Optional[Dict[str, bytes]] = None
    if killswitch_client is None and ks_dir_env:
        ks_dir_path = Path(ks_dir_env)
        ks_json_raw = env_map.get("ZEROSTACK_KILLSWITCH_KEYRING_JSON", "").strip()
        ks_secret_raw = env_map.get("ZEROSTACK_KILLSWITCH_SECRET", "").strip()
        ks_kid_raw = env_map.get("ZEROSTACK_KILLSWITCH_KID", "").strip() or "default"
        try:
            if ks_json_raw:
                parsed_kr = json.loads(ks_json_raw)
                if not isinstance(parsed_kr, dict) or not parsed_kr:
                    raise ValueError("ZEROSTACK_KILLSWITCH_KEYRING_JSON must be a non-empty JSON object")
                ks_keyring = {}
                for k_id, k_val in parsed_kr.items():
                    if type(k_id) is not str or type(k_val) is not str or not k_val:
                        raise ValueError("Killswitch keyring entries must map string kid -> non-empty string secret")
                    kb = k_val.encode("utf-8")
                    if len(kb) < _MIN_KILLSWITCH_KEY_BYTES:
                        raise ValueError(f"Killswitch secret for kid={k_id!r} must be >= {_MIN_KILLSWITCH_KEY_BYTES} bytes")
                    ks_keyring[k_id] = kb
            elif ks_secret_raw:
                kb = ks_secret_raw.encode("utf-8")
                if len(kb) < _MIN_KILLSWITCH_KEY_BYTES:
                    raise ValueError(f"ZEROSTACK_KILLSWITCH_SECRET must be >= {_MIN_KILLSWITCH_KEY_BYTES} bytes")
                ks_keyring = {ks_kid_raw: kb}
            elif (ks_dir_path / "keyring.json").exists():
                parsed_kr = _load_json(ks_dir_path / "keyring.json")
                if not parsed_kr:
                    raise ValueError("keyring.json must be non-empty")
                ks_keyring = {}
                for k_id, k_val in parsed_kr.items():
                    if type(k_id) is not str or type(k_val) is not str or not k_val:
                        raise ValueError("keyring.json entries must map string kid -> non-empty string secret")
                    kb = k_val.encode("utf-8")
                    if len(kb) < _MIN_KILLSWITCH_KEY_BYTES:
                        raise ValueError(f"keyring.json secret for kid={k_id!r} must be >= {_MIN_KILLSWITCH_KEY_BYTES} bytes")
                    ks_keyring[k_id] = kb
            else:
                raise ValueError(
                    "ZEROSTACK_KILLSWITCH_DIR requires ZEROSTACK_KILLSWITCH_KEYRING_JSON, "
                    "ZEROSTACK_KILLSWITCH_SECRET, or <dir>/keyring.json"
                )
        except Exception as exc:
            errors.append(f"Invalid killswitch configuration for ZEROSTACK_KILLSWITCH_DIR={ks_dir_env!r}: {exc}")

    if unicodedata.unidata_version != UNICODE_VERSION_EXPECTED:
        warnings.append(
            f"Runtime Unicode version {unicodedata.unidata_version!r} differs from Rust zeroleak-rs pinned table "
            f"{UNICODE_VERSION_EXPECTED!r} (see CONFORMANCE_SPEC.md §3)."
        )

    if errors or validate_only:
        return None, GatewayServeValidationResult(
            ready=not bool(errors),
            config_dir=str(cfg_path),
            host=norm_host,
            port=port,
            unix_socket=unix_socket,
            routes_loaded=len(attestations) if not errors else len(route_urls),
            egress_rules_loaded=len(egress_rules),
            sse_enabled=enable_sse,
            budget_enabled=budget_enabled,
            unresolved_env_vars=tuple(unresolved),
            errors=tuple(errors),
            warnings=tuple(warnings),
            auth_enabled=validator is not None,
            postgres_enabled=postgres_enabled,
            otlp_relay_enabled=eff_otlp_exporter is not None,
        )

    retention_policy = RetentionPolicy(tuple(attestations))
    masker = ThreeRepMasker(zeroleak.ZeroLeak())

    def _pricing_for(route_id: str) -> Dict[str, int]:
        m = route_models.get(route_id, "")
        return model_pricing.get(m, _DEFAULT_PRICING)

    def _route_selector(protocol: str, body: Dict[str, Any], norm_path: str = "") -> str:
        req_model = str(body.get("model") or "")
        resolved_model = model_aliases.get(req_model, req_model)
        # 1. Exact protocol + URI endpoint match (for path-addressed Bedrock/Vertex/Azure routes)
        if norm_path and protocol in ("bedrock", "vertex", "azure_openai"):
            for att in attestations:
                if att.protocol == protocol and att.endpoint == norm_path:
                    return att.route_id
        # 2. Exact protocol + model match
        for att in attestations:
            if att.protocol == protocol and att.model == resolved_model:
                return att.route_id
        # 3. Protocol-only fallback when single route matches
        for att in attestations:
            if att.protocol == protocol:
                return att.route_id
        return ""

    def _route_url_resolver(route_id: str) -> str:
        return route_urls[route_id]

    def _route_account_resolver(route_id: str) -> Optional[str]:
        return route_accounts.get(route_id) or None

    vertex_use_meta = any(
        bool(r.get("use_metadata_server", False))
        for r in (ret_raw.get("routes") or [])
        if isinstance(r, dict) and "vertex" in str(r.get("provider", "")).lower()
    )
    vertex_provider = VertexOAuthTokenProvider(
        service_account_path=env_map.get("GOOGLE_APPLICATION_CREDENTIALS") or None,
        static_token=env_map.get("GOOGLE_OAUTH_ACCESS_TOKEN") or None,
        egress_adapter=egress_adapter,
        use_metadata_server=vertex_use_meta,
    ) if any("vertex" in p.lower() for p in route_providers.values()) else None

    def _aws_env_refresh() -> Tuple[str, str, Optional[str], float]:
        ak = env_map.get("AWS_ACCESS_KEY_ID", "").strip()
        sk = env_map.get("AWS_SECRET_ACCESS_KEY", "").strip()
        st = env_map.get("AWS_SESSION_TOKEN", "").strip() or None
        return ak, sk, st, time.time() + 300.0

    aws_provider = AWSCredentialsProvider(
        refresh_fn=_aws_env_refresh,
    ) if any("bedrock" in p.lower() for p in route_providers.values()) else None

    def _route_auth_headers(
        route_id: str,
        method: str = "POST",
        url: str = "",
        body_bytes: bytes = b"",
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, str]:
        provider = route_providers.get(route_id, "openai")
        key_env = route_provider_env.get(route_id, "OPENAI_API_KEY")
        api_key = env_map.get(key_env, "") or None
        return build_provider_auth_headers(
            provider=provider,
            method=method,
            url=url or route_urls.get(route_id, ""),
            body=body_bytes,
            api_key=api_key,
            entra_bearer_token=env_map.get("AZURE_OPENAI_ENTRA_TOKEN") or None,
            region=route_regions.get(route_id, "us-east-1"),
            aws_secret_key=env_map.get("AWS_SECRET_ACCESS_KEY") or None,
            aws_session_token=env_map.get("AWS_SESSION_TOKEN") or None,
            aws_credentials_provider=aws_provider,
            vertex_token_provider=vertex_provider,
            extra_headers=extra_headers,
        )

    def _upstream_transport(
        route_id: str,
        protocol: str,
        masked_body: Dict[str, Any],
        safe_headers: Dict[str, str],
    ) -> UpstreamAttemptResult:
        url = _route_url_resolver(route_id)
        body_bytes = json.dumps(masked_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        hdrs = dict(safe_headers)
        hdrs["Content-Type"] = "application/json"
        try:
            hdrs.update(_route_auth_headers(route_id, "POST", url, body_bytes, hdrs))
            resp = egress_adapter.request("POST", url, headers=hdrs, body=body_bytes)
        except (EgressRedirectError, EgressError):
            raise
        except (OSError, CloudAuthError, ValueError) as exc:
            return UpstreamAttemptResult(
                status=502,
                first_byte_received=False,
                error=f"Upstream pre-connect error: {type(exc).__name__}",
            )
        try:
            raw_text = resp.body.decode("utf-8") if resp.body else "{}"
            parsed = parse_json_strict(raw_text) if parse_json_strict is not None else json.loads(raw_text)
        except Exception:
            return UpstreamAttemptResult(
                status=502,
                headers=dict(resp.headers),
                first_byte_received=True,
                error="Upstream response was not valid strict JSON",
            )
        if type(parsed) is not dict:
            return UpstreamAttemptResult(
                status=502,
                headers=dict(resp.headers),
                first_byte_received=True,
                error="Upstream JSON must be an object",
            )
        return UpstreamAttemptResult(
            status=resp.status,
            body=parsed,
            headers=dict(resp.headers),
            first_byte_received=True,
            error=None if 200 <= resp.status < 300 else f"Upstream returned HTTP {resp.status}",
        )

    stream_transport = (
        make_pinned_sse_stream_transport(egress_adapter, _route_url_resolver, _route_auth_headers)
        if enable_sse
        else None
    )

    # Wire real BudgetLedgerV2 (SQLite WAL or pooled PostgresBudgetBackend)
    ledger: Optional[BudgetLedgerV2] = None
    stream_hooks = None
    reserve_fn = None
    if budget_enabled:
        if pg_dsn:
            pg_backend = PostgresBudgetBackend(_make_postgres_conn_factory(pg_dsn))
            ledger = BudgetLedgerV2(pg_backend=pg_backend)
        else:
            ledger = BudgetLedgerV2(str(budget_db), single_coordinator=True)
        # Load budget_policy.json scopes cleanly
        bp_file = cfg_path / "budget_policy.json"
        bp_scopes = {}
        default_max_out = 16384
        if bp_file.exists():
            bp_raw = _load_json(bp_file)
            bp_scopes = bp_raw.get("scopes") or {}
            if "default_max_output_tokens" in bp_raw:
                default_max_out = max(1, int(bp_raw["default_max_output_tokens"]))
        org_limit = int(bp_scopes.get("org_limit_micro_usd", 500_000_000))
        team_limit = int(bp_scopes["team_limit_micro_usd"]) if "team_limit_micro_usd" in bp_scopes else None
        principal_limit = int(bp_scopes["principal_limit_micro_usd"]) if "principal_limit_micro_usd" in bp_scopes else None
        session_limit = int(bp_scopes["session_limit_micro_usd"]) if "session_limit_micro_usd" in bp_scopes else None
        configured_scopes: set[Tuple[str, str]] = {("org", "default")}
        configured_scopes_lock = threading.Lock()
        ledger.configure_scope("org", "default", org_limit)

        def _ensure_scope_configured(scope_type: str, scope_id: str, limit: int) -> None:
            key = (scope_type, scope_id)
            with configured_scopes_lock:
                if key in configured_scopes:
                    return
            try:
                ledger.configure_scope(scope_type, scope_id, limit)
                with configured_scopes_lock:
                    configured_scopes.add(key)
            except Exception:
                pass

        def _scope_for(identity: Any) -> Dict[str, str]:
            tenant = getattr(identity, "tenant_id", None) if identity is not None else None
            org_id = tenant if (tenant and tenant != "default") else "default"
            if org_id != "default":
                _ensure_scope_configured("org", org_id, org_limit)
            scopes: Dict[str, str] = {"org": org_id}
            if identity is not None:
                team_id = getattr(identity, "team_id", None) or getattr(identity, "team", None)
                if team_id and team_limit is not None:
                    _ensure_scope_configured("team", str(team_id), team_limit)
                    scopes["team"] = str(team_id)
                principal_id = getattr(identity, "principal_id", None)
                if principal_id and principal_limit is not None:
                    _ensure_scope_configured("principal", str(principal_id), principal_limit)
                    scopes["principal"] = str(principal_id)
                session_id = getattr(identity, "jti", None)
                if session_id and session_limit is not None:
                    _ensure_scope_configured("session", str(session_id), session_limit)
                    scopes["session"] = str(session_id)
            return scopes

        reserved_estimates: Dict[str, int] = {}
        reserved_lock = threading.Lock()

        def _reserve_budget(payload_or_est: Any, rid: str, identity: Any) -> Optional[str]:
            est = (
                estimate_request_micro_usd(
                    payload_or_est,
                    _pricing_for(rid),
                    default_max_output_tokens=default_max_out,
                )
                if isinstance(payload_or_est, Mapping)
                else max(1, int(payload_or_est) if payload_or_est else 1000)
            )
            res = ledger.reserve(_scope_for(identity), est)
            if not getattr(res, "reservation_id", None):
                return None
            with reserved_lock:
                reserved_estimates[res.reservation_id] = est
            return res.reservation_id

        def _pop_est(tok: str) -> int:
            with reserved_lock:
                return reserved_estimates.pop(tok, 1)

        def _settle_zero_budget(tok: str, _rid: str = "") -> None:
            _pop_est(tok)
            ledger.settle(tok, 0)

        def _settle_budget(tok: str, events_or_body: Any, rid: str = "") -> None:
            est = _pop_est(tok)
            actual = compute_usage_micro_usd(
                events_or_body,
                _pricing_for(rid),
                fallback_micro_usd=est,
            )
            ledger.settle(tok, min(est, actual) if actual <= est else actual)

        def _release_budget(tok: str) -> Any:
            _pop_est(tok)
            return ledger.release(tok)

        def _unknown_budget(tok: str, reason: str) -> Any:
            _pop_est(tok)
            return ledger.mark_unknown_outcome(tok, str(reason))

        stream_hooks = {
            "reserve": _reserve_budget,
            "dispatch": lambda tok, rid, _id: ledger.mark_dispatched(tok, audit_intent={"route": rid, "stream": True}),
            "release": _release_budget,
            "settle": _settle_budget,
            "settle_zero": _settle_zero_budget,
            "mark_unknown_outcome": _unknown_budget,
        }
        request_hooks = {
            "reserve": _reserve_budget,
            "dispatch": lambda tok, rid, _id: ledger.mark_dispatched(tok, audit_intent={"route": rid, "stream": False}),
            "release": _release_budget,
            "settle": _settle_budget,
            "settle_zero": _settle_zero_budget,
            "mark_unknown_outcome": _unknown_budget,
        }

        def _reserve_attempt(attempts: int, rid: str, identity: Any) -> bool:
            tok = _reserve_budget({"max_tokens": 512}, rid, identity)
            if not tok:
                return False
            ledger.mark_dispatched(tok, audit_intent={"route": rid, "attempt": attempts})
            ledger.settle(tok, _pop_est(tok))
            return True

        reserve_fn = _reserve_attempt
    else:
        request_hooks = None

    # Optional identity-bound disclosure authorizer (fail-closed by default!)
    def _disclosure_authorizer(identity: Any, _tid: str, _tok: str, _fkind: str) -> bool:
        if allow_unauth_loopback:
            return True
        return identity is not None

    # Optional AuditOutboxV2 sharing the gateway ledger DB (when explicitly supplied or OTLP active)
    eff_outbox = audit_outbox
    if eff_outbox is None and eff_otlp_exporter is not None and ledger is not None:
        try:
            from audit_outbox_v2 import AuditOutboxV2
            eff_outbox = AuditOutboxV2(
                budget_ledger=ledger,
                deployment_profile="Solo/Local",
                allow_plaintext_local=True,
            )
        except Exception as exc:
            warnings.append(f"AuditOutboxV2 auto-init skipped: {exc}")

    # Optional killswitch directory wiring via ZEROSTACK_KILLSWITCH_DIR (real keyring + high-water DB + signed envelopes)
    eff_killswitch = killswitch_client
    if eff_killswitch is None and ks_dir_env:
        try:
            from killswitch_v2 import KillswitchClient
            ks_dir_path = Path(ks_dir_env)
            ks_dir_path.mkdir(parents=True, exist_ok=True)
            eff_killswitch = KillswitchClient(
                ks_keyring or {},
                high_water_db_path=str(ks_dir_path / "ks_high_water.db"),
                single_coordinator=True,
            )
            _ks_loaded, ks_warns = _load_killswitch_envelopes(ks_dir_path, eff_killswitch, fail_on_invalid=True)
            warnings.extend(ks_warns)
        except Exception as exc:
            errors.append(f"Failed to initialize KillswitchClient from ZEROSTACK_KILLSWITCH_DIR: {exc}")
            if eff_killswitch is not None:
                try:
                    eff_killswitch.close()
                except Exception:
                    pass
            if ledger is not None:
                try:
                    ledger.close()
                except Exception:
                    pass
            return None, GatewayServeValidationResult(
                ready=False,
                config_dir=str(cfg_path),
                host=norm_host,
                port=port,
                unix_socket=unix_socket,
                routes_loaded=len(attestations),
                egress_rules_loaded=len(egress_rules),
                sse_enabled=enable_sse,
                budget_enabled=budget_enabled,
                unresolved_env_vars=tuple(unresolved),
                errors=tuple(errors),
                warnings=tuple(warnings),
                auth_enabled=validator is not None,
                postgres_enabled=postgres_enabled,
                otlp_relay_enabled=eff_otlp_exporter is not None,
            )

    dispatcher = GatewayV2Dispatcher(
        retention_policy=retention_policy,
        egress_policy=egress_policy,
        egress_adapter=egress_adapter,
        route_selector=_route_selector,
        route_account_resolver=_route_account_resolver,
        route_url_resolver=_route_url_resolver,
        route_auth_headers_resolver=_route_auth_headers,
        upstream_transport=_upstream_transport,
        stream_transport=stream_transport,
        stream_accounting_hooks=stream_hooks,
        request_accounting_hooks=request_hooks,
        model_alias_resolver=(lambda m: model_aliases.get(m, m)) if model_aliases else None,
        guard_engine=guard_engine,
        killswitch_client=eff_killswitch,
        otlp_exporter=eff_otlp_exporter,
        audit_outbox=eff_outbox,
        reserve_attempt_fn=reserve_fn,
        token_validator=validator,
        masker=masker,
        identity_disclosure_authorizer=_disclosure_authorizer,
        require_auth=require_auth,
        allow_unbudgeted=allow_unbudgeted,
        transport_enforces_egress=True,
        clock_ms=lambda: int(time.time() * 1000),
    )
    # Attach runtime handles for clean inspection/shutdown
    dispatcher._ledger = ledger  # type: ignore[attr-defined]
    dispatcher._guard = guard_engine  # type: ignore[attr-defined]
    dispatcher._killswitch = eff_killswitch  # type: ignore[attr-defined]
    dispatcher._killswitch_dir = ks_dir_env if (eff_killswitch is not None and ks_dir_env) else ""  # type: ignore[attr-defined]
    dispatcher._otlp_exporter = eff_otlp_exporter  # type: ignore[attr-defined]
    dispatcher._audit_outbox = eff_outbox  # type: ignore[attr-defined]

    return dispatcher, GatewayServeValidationResult(
        ready=True,
        config_dir=str(cfg_path),
        host=norm_host,
        port=port,
        unix_socket=unix_socket,
        routes_loaded=len(attestations),
        egress_rules_loaded=len(egress_rules),
        sse_enabled=enable_sse,
        budget_enabled=budget_enabled,
        unresolved_env_vars=(),
        errors=(),
        warnings=tuple(warnings),
        auth_enabled=validator is not None,
        postgres_enabled=postgres_enabled,
        otlp_relay_enabled=eff_otlp_exporter is not None,
    )


def egress_missing_check(eg_missing: List[str]) -> bool:
    return bool(eg_missing)


def serve_gateway(
    config_dir: Union[str, Path],
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    unix_socket: Optional[str] = None,
    budget_db: Optional[str] = None,
    allow_unbudgeted: bool = False,
    allow_unauth_loopback: bool = False,
    bind_container: bool = False,
    ca_bundle: Optional[str] = None,
    enable_sse: bool = True,
    prebuilt_dispatcher: Optional[GatewayV2Dispatcher] = None,
    prebuilt_validation: Optional[GatewayServeValidationResult] = None,
) -> None:
    if prebuilt_dispatcher is not None and prebuilt_validation is not None:
        dispatcher, val = prebuilt_dispatcher, prebuilt_validation
    else:
        dispatcher, val = build_gateway_from_config_dir(
            config_dir,
            host=host,
            port=port,
            unix_socket=unix_socket,
            budget_db=budget_db,
            allow_unbudgeted=allow_unbudgeted,
            allow_unauth_loopback=allow_unauth_loopback,
            bind_container=bind_container,
            ca_bundle=ca_bundle,
            enable_sse=enable_sse,
        )
    if not val.ready or dispatcher is None:
        raise RuntimeError(f"Gateway config validation failed: {'; '.join(val.errors)}")
    server = PrivateGatewayV2Server(
        dispatcher,
        host=None if unix_socket else val.host,
        port=0 if unix_socket else val.port,
        uds_path=unix_socket,
        allow_non_loopback=bind_container,
    )
    otlp_relay = None
    otlp_exp = getattr(dispatcher, "_otlp_exporter", None)
    outbox_obj = getattr(dispatcher, "_audit_outbox", None) or getattr(dispatcher, "_ledger", None)
    if otlp_exp is not None and outbox_obj is not None and (
        hasattr(outbox_obj, "claim_pending_outbox") or hasattr(outbox_obj, "claim_pending_batch")
    ):
        otlp_relay = OutboxOTLPRelay(outbox_obj, otlp_exp)
        otlp_relay.start()
    ks_poller = None
    ks_dir_attr = getattr(dispatcher, "_killswitch_dir", "")
    ks_obj_attr = getattr(dispatcher, "_killswitch", None)
    if ks_dir_attr and ks_obj_attr is not None:
        ks_poller = KillswitchDirPoller(ks_dir_attr, ks_obj_attr)
        ks_poller.start()
    server.start()
    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    target = unix_socket if unix_socket else f"http://{server.host}:{server.port}"
    print(f"ZeroStack gateway v2.1.0 listening on {target} (routes={val.routes_loaded}, auth={val.auth_enabled}, sse={val.sse_enabled}, postgres={val.postgres_enabled}, otlp_relay={otlp_relay is not None})", flush=True)
    try:
        while not stop_evt.is_set():
            stop_evt.wait(0.5)
    finally:
        if ks_poller is not None:
            try:
                ks_poller.stop()
            except Exception:
                pass
        if otlp_relay is not None:
            try:
                otlp_relay.stop()
            except Exception:
                pass
        server.stop()
        ks_obj = getattr(dispatcher, "_killswitch", None)
        if ks_obj is not None and hasattr(ks_obj, "close"):
            try:
                ks_obj.close()
            except Exception:
                pass
        ledger = getattr(dispatcher, "_ledger", None)
        if ledger is not None:
            try:
                ledger.close()
            except Exception:
                pass


__all__ = [
    "GatewayServeValidationResult",
    "is_loopback_host",
    "normalize_bind_host",
    "resolve_env_placeholders",
    "estimate_request_micro_usd",
    "compute_usage_micro_usd",
    "OutboxOTLPRelay",
    "KillswitchDirPoller",
    "build_gateway_from_config_dir",
    "serve_gateway",
]
