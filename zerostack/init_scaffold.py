#!/usr/bin/env python3
"""
ZeroStack v2.0 — Graduated Maturity Scaffold (`zerostack init --level <0|1|2|3>`)
=================================================================================
Pure Python standard library implementation conforming to ADR-018 §1 & §3 (Gate G5):
- Scaffolds reproducible, secret-free enterprise configurations by maturity level:
  * Level 0: Neutral private gateway (`store=false`, loopback/UDS, `policy.json`, `models.json`, `retention_policy.json`)
  * Level 1: Deep AuthZ & default-deny tool registry (`egress_policy.json`, RFC 8785-pinned `registry.lock.json`, `identity_profile.json` w/ `absent_groups_means_empty: false`)
  * Level 2: Shadow/HITL writes & hard budgets (`hitl_policy.json` w/ `dry_run: true`, `min_burn_in_days: 14`, `enforce_sod: true`; `budget_policy.json` w/ canonical decimal strings)
  * Level 3: Headless automation & observability (`otel-collector-zerostack-v2.yaml`, `sandbox_profile.json`, `webhook_policy.json`)
- Safety: rejects `..` or symlink target dir, refuses overwriting existing files unless
  `force=True`, writes atomically (`tempfile` + `os.replace`) with `0o600` perms, zero
  hardcoded secrets (`${ENV_VAR}` placeholders only), and embeds RFC 8785 `manifest_sha256`.

Zero third-party dependencies: 100% Python standard library.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from zeromcp_jcs import jcs_sha256


class InitScaffoldError(RuntimeError):
    """Raised when `zerostack init` refuses an unsafe or conflicting scaffold."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class InitScaffoldResult:
    level: int
    target_dir: str
    files_written: Tuple[str, ...]
    manifest_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "level": self.level,
            "target_dir": self.target_dir,
            "files_written": list(self.files_written),
            "manifest_sha256": self.manifest_sha256,
        }


def _atomic_write_0600(path: Path, content: str, *, allow_overwrite: bool) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    fd_owned = True
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        fd_owned = False
        with fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if allow_overwrite:
            os.replace(tmp_name, path)
        else:
            try:
                os.link(tmp_name, path)
            except FileExistsError as exc:
                raise InitScaffoldError(
                    "INIT_FILE_EXISTS",
                    f"Refusing to overwrite existing file without force=True: {path.name}",
                ) from exc
            os.unlink(tmp_name)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _fsync_dir(dir_path: Path) -> None:
    if os.name != "posix":
        return
    dfd = os.open(str(dir_path), os.O_RDONLY)
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (22, 95):  # EINVAL/ENOTSUP on special virtual FS
            raise
    finally:
        os.close(dfd)


def _build_level_files(level: int) -> Dict[str, str]:
    files: Dict[str, str] = {}

    # Level 0 — Neutral private gateway
    files["policy.json"] = json.dumps({
        "schema_version": 1,
        "revision": "1",
        "default_decision": "DENY",
        "rules": [
            {
                "id": "no-surrogate-egress",
                "when": "tool",
                "level": "enforce",
                "deny_tools": ["external_*"],
                "block_surrogate_egress": True,
                "say": "Masked PII surrogates may not exit the enclave.",
            }
        ],
    }, indent=2) + "\n"

    files["models.json"] = json.dumps({
        "schema_version": 1,
        "revision": "1",
        "bind_mode": "loopback_only",
        "bind_address": "127.0.0.1",
        "aliases": {
            "default": "gpt-4o-mini",
            "reasoning": "${REASONING_MODEL_ALIAS}",
            "claude": "claude-sonnet-4-20250514",
        },
        "pricing_micro_usd_per_1k": {
            "gpt-4o-mini": {"input": 150, "output": 600},
            "claude-sonnet-4-20250514": {"input": 3000, "output": 15000},
        },
        "openai_force_store_false": True,
    }, indent=2) + "\n"

    import time as _t_init
    _now_ms = int(_t_init.time() * 1000)
    _exp_ms = _now_ms + 90 * 24 * 60 * 60 * 1000
    files["retention_policy.json"] = json.dumps({
        "schema_version": 1,
        "strict_mode": True,
        "routes": [
            {
                "route_id": "primary-openai",
                "provider": "openai",
                "protocol": "openai",
                "endpoint": "/v1/chat/completions",
                "upstream_url": "https://api.openai.com/v1/chat/completions",
                "model": "gpt-4o-mini",
                "region": "us",
                "account_or_project": "${OPENAI_ACCOUNT_ID}",
                "owner": "platform-security",
                "zdr_contractual_attestation_ref": "${ZDR_ATTESTATION_REF}",
                "verified_at_ms": _now_ms,
                "expires_at_ms": _exp_ms,
                "feature_eligibility": ["chat_completions", "streaming", "tools"],
            },
            {
                "route_id": "primary-openai-responses",
                "provider": "openai",
                "protocol": "openai_responses",
                "endpoint": "/v1/responses",
                "upstream_url": "https://api.openai.com/v1/responses",
                "model": "gpt-4o-mini",
                "region": "us",
                "account_or_project": "${OPENAI_ACCOUNT_ID}",
                "owner": "platform-security",
                "zdr_contractual_attestation_ref": "${ZDR_ATTESTATION_REF}",
                "verified_at_ms": _now_ms,
                "expires_at_ms": _exp_ms,
                "feature_eligibility": ["responses", "streaming"],
            },
            {
                "route_id": "primary-anthropic",
                "provider": "anthropic",
                "protocol": "anthropic",
                "endpoint": "/v1/messages",
                "upstream_url": "https://api.anthropic.com/v1/messages",
                "model": "claude-sonnet-4-20250514",
                "region": "us",
                "account_or_project": "${ANTHROPIC_ACCOUNT_ID}",
                "owner": "platform-security",
                "zdr_contractual_attestation_ref": "${ZDR_ATTESTATION_REF}",
                "verified_at_ms": _now_ms,
                "expires_at_ms": _exp_ms,
                "feature_eligibility": ["messages", "streaming", "tools"],
            },
        ],
    }, indent=2) + "\n"

    if level >= 1:
        files["egress_policy.json"] = json.dumps({
            "schema_version": 1,
            "default_action": "DENY",
            "allow_redirects": False,
            "ignore_env_proxies": True,
            "rules": [
                {
                    "allowed_hosts": ["api.openai.com", "api.anthropic.com"],
                    "allowed_ports": [443],
                    "allowed_cidrs": ["${APPROVED_PROVIDER_CIDR}"],
                }
            ],
        }, indent=2) + "\n"

        sample_meta = {
            "name": "snowflake.query_warehouse",
            "version": "1.0.0",
            "description": "Execute a least-privilege read-only warehouse query.",
            "input_schema": {
                "type": "object",
                "required": ["sql"],
                "properties": {"sql": {"type": "string"}},
            },
        }
        files["registry.lock.json"] = json.dumps({
            "schema_version": 1,
            "default_access_mode": "UNCLASSIFIED",
            "unclassified_policy": "DENY",
            "tools": {
                "snowflake.query_warehouse@1.0.0": {
                    **sample_meta,
                    "access_mode": "SENSITIVE_READ",
                    "required_scopes": ["warehouse.read"],
                    "metadata_sha256": jcs_sha256(sample_meta),
                    "server_identity": "${SNOWFLAKE_SERVER_IDENTITY}",
                    "revoked": False,
                }
            },
        }, indent=2) + "\n"

        files["identity_profile.json"] = json.dumps({
            "schema_version": 1,
            "absent_groups_means_empty": False,
            "trust_domains": {
                "internal_zeromcp": {
                    "allowed_algs": ["HS256"],
                    "iss": "https://zeromcp.local",
                    "aud": "zeromcp-runtime",
                    "tenant_id": "${TENANT_ID}",
                    "secret_env": "ZEROMCP_AUTH_SECRET",
                },
                "external_idp": {
                    "allowed_algs": ["RS256", "ES256"],
                    "iss": "${IDP_ISSUER_URL}",
                    "aud": "${GATEWAY_AUDIENCE}",
                    "tenant_id": "${TENANT_ID}",
                    "jwks_url": "${IDP_JWKS_URL}",
                    "require_delegated_user": True,
                },
            },
        }, indent=2) + "\n"

    if level >= 2:
        files["hitl_policy.json"] = json.dumps({
            "schema_version": 1,
            "dry_run": True,
            "min_burn_in_days": 14,
            "enforce_sod": True,
            "allow_local_self_approval": False,
            "volatile_vault_policy": "REACQUIRE_IMMUTABLE_REF",
            "approval_keyring_env": "ZEROSTACK_APPROVAL_KEYRING_REF",
        }, indent=2) + "\n"

        files["budget_policy.json"] = json.dumps({
            "schema_version": 1,
            "hard_ceiling": True,
            "currency_unit": "micro_usd",
            "scopes": {
                "session_limit_micro_usd": "500000",
                "principal_limit_micro_usd": "5000000",
                "team_limit_micro_usd": "50000000",
                "org_limit_micro_usd": "500000000",
            },
        }, indent=2) + "\n"

    if level >= 3:
        files["otel-collector-zerostack-v2.yaml"] = (
            "# ZeroStack v2.0 Loopback-Only OpenTelemetry Collector Config\n"
            "receivers:\n"
            "  otlp:\n"
            "    protocols:\n"
            "      http:\n"
            '        endpoint: "127.0.0.1:4318"\n'
            "        include_metadata: false\n"
            "processors:\n"
            "  memory_limiter:\n"
            "    check_interval: 1s\n"
            "    limit_mib: 256\n"
            "    spike_limit_mib: 64\n"
            "  batch:\n"
            "    timeout: 2s\n"
            "    send_batch_size: 256\n"
            "exporters:\n"
            "  otlphttp/downstream:\n"
            '    endpoint: "${OTEL_DOWNSTREAM_HTTPS_URL}"\n'
            "    sending_queue:\n"
            "      enabled: true\n"
            "      queue_size: 2048\n"
            "    headers:\n"
            '      Authorization: "Bearer ${OTEL_DOWNSTREAM_TOKEN}"\n'
            "service:\n"
            "  pipelines:\n"
            "    logs:\n"
            "      receivers: [otlp]\n"
            "      processors: [memory_limiter, batch]\n"
            "      exporters: [otlphttp/downstream]\n"
            "    traces:\n"
            "      receivers: [otlp]\n"
            "      processors: [memory_limiter, batch]\n"
            "      exporters: [otlphttp/downstream]\n"
        )
        files["sandbox_profile.json"] = json.dumps({
            "schema_version": 1,
            "read_only_rootfs": True,
            "network_mode": "none",
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges"],
            "user": "65532:65532",
            "memory": "512m",
            "pids_limit": 128,
            "tmpfs": "/tmp:rw,noexec,nosuid,size=64m",
            "uds_proxy_dir": "/run/zerostack",
        }, indent=2) + "\n"

        files["webhook_policy.json"] = json.dumps({
            "schema_version": 1,
            "bind_delivery_id": True,
            "max_skew_s": 300,
            "allow_unbudgeted": False,
            "secret_env": "ZEROSTACK_WEBHOOK_SECRET",
        }, indent=2) + "\n"

    return files


def scaffold_level(
    target_dir: str | Path,
    level: int,
    *,
    force: bool = False,
    group_readable: bool = False,
) -> InitScaffoldResult:
    """Writes secret-free ZeroStack v2.1 config scaffold for maturity level 0..3."""
    if type(level) is not int or level not in (0, 1, 2, 3):
        raise InitScaffoldError("INIT_INVALID_LEVEL", f"level must be integer 0, 1, 2, or 3 (got {level!r})")
    if type(force) is not bool:
        raise InitScaffoldError("INIT_INVALID_ARG", "force must be a strict bool")

    raw_path = Path(target_dir)
    if ".." in raw_path.parts:
        raise InitScaffoldError("INIT_UNSAFE_PATH", "target_dir must not contain '..'")
    if raw_path.is_symlink():
        raise InitScaffoldError("INIT_UNSAFE_PATH", "target_dir must not be a symlink")

    dest = raw_path.resolve()
    files = _build_level_files(level)

    # Compute deterministic RFC 8785 manifest digest over filenames + contents
    manifest_body = {
        "schema_version": 1,
        "zerostack_version": "2.1.0",
        "maturity_level": level,
        "file_digests": {
            name: jcs_sha256({"content": content})
            for name, content in sorted(files.items())
        },
    }
    manifest_sha = jcs_sha256(manifest_body)
    files["zerostack.manifest.json"] = json.dumps({
        **manifest_body,
        "manifest_sha256": manifest_sha,
    }, indent=2) + "\n"

    # Refuse overwrite & ALL symlinks (incl. dangling) BEFORE writing ANY file
    for name in sorted(files):
        cand = dest / name
        if cand.is_symlink():
            raise InitScaffoldError("INIT_UNSAFE_PATH", f"Refusing to overwrite symlink: {name}")
    if not force:
        collisions = sorted(name for name in files if os.path.lexists(str(dest / name)))
        if collisions:
            raise InitScaffoldError(
                "INIT_FILE_EXISTS",
                f"Refusing to overwrite existing file(s) without force=True: {collisions}",
            )

    if not dest.exists():
        dest.mkdir(parents=True, mode=0o700, exist_ok=True)
    written: List[str] = []
    mode = 0o640 if group_readable else 0o600
    for name in sorted(files):
        fp = dest / name
        _atomic_write_0600(fp, files[name], allow_overwrite=force)
        if mode != 0o600:
            os.chmod(fp, mode)
        written.append(name)
    _fsync_dir(dest)

    return InitScaffoldResult(
        level=level,
        target_dir=str(dest),
        files_written=tuple(written),
        manifest_sha256=manifest_sha,
    )


__all__ = [
    "InitScaffoldError",
    "InitScaffoldResult",
    "scaffold_level",
]
