# ZeroStack v2.0 Python/Rust Shared Conformance Specification (`v2.0.0` GA)

**Status:** Frozen for `v2.0.0` GA (`ADR-018`)  
**Targets:** `zerostack` (Python 3.10+ stdlib), `zeroguard-rs` (Rust), `zeromcp-rs` (Rust)  
**Machine-Readable Vectors:** `tests/conformance_vectors/v2_core_vectors.json` (ASCII-escaped `\uXXXX` for byte-exact cross-platform fidelity)

**Release Criterion:** Zero unexplained security-decision divergence across supported Python and Rust implementations. Shared conformance vectors execute in CI starting at **Gate G1**.

---

## 1. Canonical JSON Serialization (RFC 8785 / JCS)

All cryptographic digests (approval action bindings, `registry.lock.json` schema/manifest digests, receipt/approval envelopes, and cross-language parity hashes) MUST serialize via **RFC 8785 (JSON Canonicalization Scheme)**:

1. **Duplicate Keys:** Parsers MUST **reject** JSON objects containing duplicate keys — **including escaped-equivalent keys** (e.g., `{"a":1,"\u0061":2}`) — after string unescaping and before canonicalization (`INVALID_JSON_DUPLICATE_KEY`).
2. **Invalid Unicode / Lone Surrogates:** Parsers MUST **reject** unpaired UTF-16 lone surrogates (`\uD800`–`\uDFFF` without valid pair) (`INVALID_JSON_LONE_SURROGATE`).
3. **Whitespace:** Zero extraneous whitespace outside string literals (`:` and `,` separators only).
4. **Object Property Ordering:** Sort object member names lexicographically by **UTF-16 code units** (RFC 8785 §3.2.3 — supplementary characters `> U+FFFF` encode as surrogate pairs and sort before BMP codepoints `>= U+E000`).
5. **Numeric Formatting & Exact Integer Rule:**
   - Reject `NaN`, `Infinity`, and `-Infinity` (`INVALID_JSON_NON_FINITE`).
   - Normalize `-0.0` to `0`.
   - Serialize all permitted JSON numbers using **complete RFC 8785 §3.2.2.3 / ECMAScript `Number.toString()` formatting** (e.g., `1.0` → `1`, `1e-6` → `0.000001`, `1e-7` → `1e-7`, `1e20` → `100000000000000000000`, `1e21` → `1e+21`).
   - **Lexical Safe-Integer Bound vs. Binary64 Serialization:** Because RFC 8785 numbers are IEEE-754 binary64 doubles, **raw JSON integer tokens** (no `.` and no `e`/`E`) with magnitude **`> 2^53 - 1` (`9007199254740991`)** MUST be rejected during strict parsing (`INVALID_JSON_UNSAFE_INTEGER`). Floating-point inputs such as `1e16`, `1e20`, and `1e21` are valid binary64 serializer inputs under RFC 8785 §3.2.2.3 (Appendix B).
   - **Field-Level Canonical Decimal Strings:** Monetary amounts (`*_micro_usd`), monotonic generations, and `*_ms` timestamps MUST **always** be encoded as canonical decimal strings matching `^(0|-?[1-9][0-9]*)$` validated within `[-9223372036854775808, 9223372036854775807]` inside digested JSON (regardless of magnitude, so a value never has two encodings).
6. **Strings:** Preserve raw Unicode characters without unnecessary `\uXXXX` escaping except control characters `U+0000`–`U+001F` (using `\b`, `\f`, `\n`, `\r`, `\t`, or lowercase `\u00xx`), `"`, and `\`, per RFC 8785 §3.2.2.2.
7. **Digest Algorithm:** `SHA-256` over UTF-8 bytes of the canonical JCS string, lowercase 64-character hex.

---

## 2. Monetary Arithmetic & Reservation State Machine (Integer Micro-Dollars)

- **Unit & Encoding:** `1 USD = 1_000_000 micro_usd` (signed `i64` range; reject negative costs/reservations/limits). Encode as canonical decimal strings inside RFC 8785 digested JSON.
- **Overflow-Safe Rounding:** Compute `token_cost_micro_usd = ceil((tokens * price_per_1m_micro_usd) / 1_000_000)` using **checked `i128`** intermediate arithmetic (`(tokens * price + 999_999) / 1_000_000`), and **checked narrowing back to signed `i64`**; deny with `BUDGET_ARITHMETIC_OVERFLOW` if intermediate math overflows `i128` OR if the resulting micro-dollar cost exceeds `i64::MAX`.
- **Reservation Lifecycle (Strictly Exclusive Terminal States):**
  - Permitted transitions ONLY:
    - `RESERVED -> DISPATCHED` (committed in pre-dispatch TX alongside approval nonce consume & audit intent)
    - `RESERVED -> RELEASED` (pre-dispatch cancel, policy deny, or HITL pending-approval release)
    - `RESERVED -> EXPIRED` (auto-expire **only** undispatched `RESERVED` rows after bounded TTL)
    - `DISPATCHED -> SETTLED` (actual usage reconciled; releases `max(0, reserved - actual)`; if `actual > reserved`, record overrun and trip scope breaker for subsequent requests)
    - `DISPATCHED -> UNKNOWN_OUTCOME` (timeout, stream abort, or post-dispatch failure; **preserves liability** until reconciled)
    - `UNKNOWN_OUTCOME -> SETTLED` (manual/async reconciliation)
  - All other transitions (including `settle` after `RELEASED`/`EXPIRED`, `release` after `DISPATCHED`/`SETTLED`, or `release` after `UNKNOWN_OUTCOME`) MUST fail with `BUDGET_INVALID_TRANSITION` and zero balance mutation.
  - Idempotent `settle` with the **same** `actual_micro_usd` returns the existing settlement receipt (no-op). Duplicate `settle` with a **different** `actual_micro_usd` MUST fail with `BUDGET_SETTLEMENT_CONFLICT` and hold for reconciliation.
- **Scope Formula & Failover:** Across every applicable scope (`session`, `principal`, `team`, `org`), `available = limit - committed - reserved`. Pre-dispatch reservation succeeds atomically iff `reserve <= available` on **all** scopes; otherwise fail with `BUDGET_EXCEEDED` and zero partial mutation. Reserve **each potentially chargeable attempt/failover independently**.
- **HITL & Mode Policy:** Multi-day HITL proposals release any pre-approval reservation while pending and re-reserve atomically at execution. Policy-mandated hard-ceiling mode cannot be downgraded by callers.

---

## 3. Unicode Normalization-Segment Mapping (`ZeroLeak` `ZLK-SEC-15`)

1. **Three Representations & Fixed Order:**
   - `original`: Immutable exact input string (never overwritten).
   - `detection_shadow`: Built strictly in fixed order: **(1) Unicode NFKC normalization → (2) remove Unicode General Category `Cf` format characters**. *(Known edge case: `e\u200b\u0301` leaves decomposed combining mark after `Cf` removal; variation selectors, `U+034F`, Hangul fillers, and en-dashes/`U+2010` are documented residual risks in `THREAT_MODEL_AND_FAILURE_MATRIX.md`.)*
   - `redacted_transport`: Built strictly by replacing mapped spans in `original`.
2. **Unicode Version Tracking:** Record `unicodedata.unidata_version` (Python) and pinned crate Unicode table version (Rust) in conformance receipts. Supported runtime version matrix defines whether mismatches warn (`Solo/Local`) or fail CI (`G1`+).
3. **Segment Provenance Rules:**
   - Maintain monotonic mapping from `[shadow_start, shadow_end)` spans back to `[orig_start, orig_end)` codepoint (and UTF-8 byte) spans in `original`.
   - Do **not** assume 1:1 codepoint indexing or splitting solely at `ccc == 0`.
   - **Ambiguous/Partial-Segment Rule:** If a detected match starts or ends inside a multi-character normalization segment (e.g., partial match inside ligature `ﬁ` → `fi`), **expand** `[orig_start, orig_end)` to cover the complete enclosing original segment.
   - **Unmappable Fallback Rule:** If provenance cannot be established safely, redact the enclosing field or reject processing (fail closed).
4. **Restoration Invariant:** Unmasking restores exclusively from `original` spans. Non-matching emoji ZWJ sequences and signed thinking blocks MUST remain byte-identical.

---

## 4. Identity, Scope Parsing & Group Overage Semantics

1. **Trusted-Config Trust-Domain Separation & Numbered Validation Precedence:**
   - Select profile strictly from **trusted server config**, never from token headers/claims.
   - `internal_zeromcp`: `HS256` only; requires `iss`, `aud`, `exp`, `token_purpose`, `sub`, and `tenant_id` (matching configured tenant).
   - `external_idp` (e.g., Entra ID OBO / Okta): issuer-pinned asymmetric algorithms (`RS256`/`ES256`) only; ignore token-supplied `jku`/`x5u`/`jwk`.
   - **Numbered Token Validation Order (First Failure Wins):**
     1. Trusted-config domain & algorithm check (reject `alg: none`, `HS256` on `external_idp`, or non-`HS256` on `internal_zeromcp` → `ALG_CONFUSION_DENIED`).
     2. Reject any header containing unknown `crit` extensions (`UNKNOWN_CRIT`).
     3. Verify cryptographic signature using issuer-pinned key/hook (`INVALID_SIGNATURE`).
     4. Verify required claims are present and well-typed (`MISSING_CLAIM`).
     5. Verify exact `iss` and bound `tenant_id`/`tid` (`TOKEN_ISS_TENANT_MISMATCH`).
     6. Verify `aud` matches trusted audience (`TOKEN_AUD_INVALID`).
     7. Verify `now < exp + skew` (`TOKEN_EXPIRED`, skew `<= 60s`) and if `nbf` present `now >= nbf - skew` (`TOKEN_NOT_YET_VALID`).
     8. Verify token-type / Entra delegated-user predicate: reject ID tokens (`idtyp == "id"`, or `nonce` without `scp`/`roles`) and app-only tokens (`idtyp == "app"`, or missing delegated user claim/scope `scp`) with `INVALID_TOKEN_TYPE`.
2. **Canonical Principal ID Grammar:**
   - Format: `<scheme>:<tenant_id>:<principal_id>`. Segments MUST NOT contain raw `:`. UUID/GUID segments MUST be lowercased before comparison or hashing.
   - **Entra ID OBO Profile:** Use `entra:<tid>:<oid>` (never email or pairwise `sub` for cross-app SoD). Internal tokens use `<scheme>:<tenant_id>:<sub_without_colons>` (e.g., `agent:tenant_acme:ops-bot`).
3. **Scope Parsing & RFC 8693 §4.1 Delegation:**
   - Exact token matching only (never substring): Entra `scp` (space-delimited string), Okta `scp` (array of strings), RFC 8693 `scope` (space-delimited string).
   - Evaluate **top-level claims** only for authorization. Current `act` identifies the actor only; nested `act.act` entries are informational, and **neither `act.scp`/`act.roles` nor historical actors grant privileges**.
4. **Group Membership State (`KNOWN` | `UNKNOWN`):**
   - Set `groups_state = "UNKNOWN"` if ANY of:
     - `hasgroups` is truthy or malformed (not boolean `false`),
     - `_claim_names` is malformed (non-object) OR is an object containing `"groups"`,
     - `groups` claim is present but malformed (not a list of strings), or
     - `groups` claim is **absent** (default `UNKNOWN` unless issuer profile explicitly sets `absent_groups_means_empty: true`).
   - Never fetch URLs from `_claim_sources`.
   - If an applicable policy rule references `required_groups` **or** `denied_groups` and `groups_state == "UNKNOWN"`, return **`DENY` (`GROUP_OVERAGE_UNKNOWN`)**, **even if an independent role-allow rule matches**. Non-group rules remain unaffected.

---

## 5. `ToolRegistry` Semver, Digest Pinning & Complete 12-Step Decision Ladder

1. **Identifier Grammar:** `<connector>.<action>@<semver>` matching SemVer 2.0.0.
2. **Pinning Digest:**
   - `metadata_sha256 = SHA256(RFC8785({"name": name, "version": version, "description": description, "input_schema": input_schema}))`. *(Optional `outputSchema`/`title` are excluded in lock schema v1 and explicitly noted; future lock v2 may extend.)*
   - Local tools also pin `artifact_sha256`; remote tools pin `server_identity`.
3. **6-Tier Admin-Assigned `access_mode`:** `UNCLASSIFIED`, `VERIFIED_READ`, `SENSITIVE_READ`, `MUTATING`, `EXTERNAL_EFFECT`, `PRIVILEGED`. Missing/unknown/invalid values normalize to `UNCLASSIFIED`. Ignore self-reported MCP hints (`readOnlyHint`, etc.).
4. **Deterministic 12-Step Precedence Ladder (First Match Wins):**
   1. Revoked / blocked-deprecated → `DENY` (`TOOL_REVOKED_DENIED`)
   2. Metadata/artifact/server-identity drift vs `registry.lock.json` → `DENY` (`TOOL_DRIFT_DENIED`)
   3. Unregistered or `UNCLASSIFIED` → `DENY` (`UNCLASSIFIED_DENY`)
   4. Explicit `deny_tools` or `deny_access_modes` match → `DENY` (`ACCESS_MODE_DENIED`)
   5. `allow_tools` is **present** (distinguishing absent `null` from empty `[]` which denies ALL) and tool does not match → `DENY` (`ALLOWLIST_DENIED`)
   6. Policy references `denied_groups` or `required_groups` AND `groups_state == "UNKNOWN"` → `DENY` (`GROUP_OVERAGE_UNKNOWN`)
   7. `denied_groups` match (`groups_state == "KNOWN"`) → `DENY` (`GROUP_DENIED`)
   8. Missing `required_scopes`, `required_roles`, or `required_groups` — **AND `MUTATING`/`EXTERNAL_EFFECT` with no configured `required_scopes` MUST DENY** → `DENY` (`SCOPE_DENIED`)
   9. `SENSITIVE_READ` without affirmative `data_access_policy` grant → `DENY` (`DATA_ACCESS_DENIED`)
   10. `PRIVILEGED` without explicit `privileged_grant` → `DENY` (`ACCESS_MODE_DENIED`)
   11. Mode disposition:
       - `VERIFIED_READ` or granted `SENSITIVE_READ`: `ALLOW_LIVE` (both live & `DRY_RUN=true`)
       - `MUTATING` or `EXTERNAL_EFFECT` (with scope): live → `ALLOW_LIVE` (or `REQUIRE_APPROVAL` if HITL policy); `DRY_RUN=true` → `INTERCEPT_SHADOW`
       - `PRIVILEGED` (with grant): live → `ALLOW_LIVE` (or `REQUIRE_APPROVAL` if HITL policy); `DRY_RUN=true` → **`INTERCEPT_SHADOW`**
   12. Terminal default → `DENY` (`DEFAULT_DENY`).

---

## 6. Killswitch Monotonic Generation & Monotonic Lease Semantics

Evaluation input tuple:
`(scope_key, active_killed, active_generation, last_verified_generation, active_state_digest, last_verified_state_digest, now_ms, lease_expires_at_ms, is_sensitive_or_mutating, is_authorized_health_check)`

*(Local implementations MUST track lease elapsed age with a monotonic clock; process restart initializes lease state as expired/unverified until refreshed.)*

1. **Stale / Conflicting Generation Rejection:**
   - Reject `incoming_generation < last_verified_generation` (`accepted = false`).
   - At `incoming_generation == last_verified_generation`: accept **only** if authenticated payload `state_digest == last_verified_state_digest` (identical repetition — note that identical repetition alone does **not** renew a lease; lease renewal requires a fresh authenticated response from the killswitch authority). Reject any conflicting state (e.g., `active_killed=false` at same generation) with `accepted = false`.
   - Any state change (especially re-enable) requires **`incoming_generation > last_verified_generation`**.
2. **Active Kill Precedence:** If `active_killed == true` on any matching scope (`global`, `tenant`, `team`, `provider`, `agent`, `tool`), return `DENY` (`KILLSWITCH_ACTIVE`).
3. **Lease Expiry Boundary:** Expired when **`now_ms >= lease_expires_at_ms`** (consistent with strict `<` validity elsewhere):
   - If `is_authorized_health_check == true` AND `is_sensitive_or_mutating == false`: return `ALLOW_DEGRADED`.
   - Otherwise (including ordinary `VERIFIED_READ` and all sensitive/mutating ops): return `DENY` (`KILLSWITCH_LEASE_EXPIRED`).
4. **Receipt Status Enum:** `command_accepted` | `worker_acknowledged` | `enforcement_confirmed`.

---

## 7. Authenticated Approval Envelope, Digest, Replay & Separation of Duties (SoD)

1. **Canonical Action Digest (`action_sha256`):**
   ```text
   SHA256(RFC8785({
     "tenant_id": tenant_id,
     "requester_principal": requester_principal,
     "initiating_human": initiating_human,
     "tool_name": tool_name,
     "tool_version": tool_version,
     "destination": destination,
     "resource_id": resource_id,
     "canonical_args": args,
     "policy_version": policy_version
   }))
   ```
   *(All numeric values `> 2^53 - 1` encoded as canonical decimal strings; re-acquired references must be immutable/versioned or material value change requires re-approval.)*
2. **Authenticated Approval Envelope (Verify BEFORE Trusting Any Field):**
   ```json
   {
     "envelope_version": 1,
     "alg": "HS256",
     "kid": "approvals-k1",
     "payload": {
       "approval_id": "...",
       "tenant_id": "...",
       "action_sha256": "...",
       "nonce": "...",
       "expires_at_ms": "1798225200000",
       "approver_id": "entra:tid:oid-approver",
       "approved_at_ms": "1798221600000",
       "approver_entitlement_ref": "role:ops-approver"
     },
     "sig": "<unpadded base64url HMAC-SHA256 over RFC8785({'domain':'zerostack.approval.v1','envelope_version':...,'alg':...,'kid':...,'payload':...})>"
   }
   ```
   Pin `alg` and `envelope_version` per `kid`. Verify `sig` over the **full domain-separated envelope (excluding `sig`)** using constant-time comparison **before** trusting `envelope_version`, `alg`, `expires_at_ms`, `nonce`, `approver_id`, or `action_sha256`. Tampering fails with `APPROVAL_ENVELOPE_INVALID`. *(Tamper-evident integrity only; no non-repudiation claim.)*
3. **Validation Precedence Order (First Failure Wins):**
   1. Envelope HMAC invalid / wrong pinned `alg` or `envelope_version` / unknown `kid` → `APPROVAL_ENVELOPE_INVALID`
   2. `approval.action_sha256 != computed_action_sha256` → `APPROVAL_DIGEST_MISMATCH`
   3. `now_ms >= approval.expires_at_ms` → `APPROVAL_EXPIRED`
   4. `nonce` already consumed (checked before steps 5–6; **consumed only after steps 5–6 pass**, atomically inside pre-dispatch TX) → `APPROVAL_REPLAYED`
   5. **Separation of Duties (Canonical Tenant-Scoped IDs):**
      - Outside `Solo/Local`: if agent/service requester lacks `initiating_human` (unless registered autonomous principal with named `owner_principal`), deny with `APPROVAL_SOD_VIOLATION`.
      - Deny if `approver_id == requester_principal` OR `approver_id == initiating_human` OR `approver_id == owner_principal` (`APPROVAL_SOD_VIOLATION`), unless `deployment_profile == "Solo/Local"` AND `allow_local_self_approval == true` (recording `sod_override: true`).
   6. Current approver entitlement check (`APPROVER_UNENTITLED` if unentitled) & execution-time policy reauthorization pass.

---

## 8. Canonical Cross-Language Error Enum

| Code | Meaning |
| :--- | :--- |
| `INVALID_JSON_DUPLICATE_KEY` | Duplicate object key (incl. escaped-equivalent) rejected prior to JCS hashing |
| `INVALID_JSON_NON_FINITE` | `NaN`, `Infinity`, or `-Infinity` rejected |
| `INVALID_JSON_LONE_SURROGATE` | Unpaired UTF-16 surrogate rejected |
| `INVALID_JSON_UNSAFE_INTEGER` | Raw JSON integer outside `±(2^53 - 1)` rejected in digested JSON |
| `ALG_CONFUSION_DENIED` | Unexpected/insecure JWT algorithm for trusted issuer domain |
| `UNKNOWN_CRIT` | Token header contains an unsupported `crit` extension |
| `INVALID_SIGNATURE` | Cryptographic token signature verification failed |
| `MISSING_CLAIM` | Required claim absent or malformed in validated token |
| `INVALID_TOKEN_TYPE` | Non-delegated app-only or ID token presented where delegated user access token is required |
| `TOKEN_AUD_INVALID` | Token `aud` claim does not match trusted audience |
| `TOKEN_ISS_TENANT_MISMATCH` | Token `iss` claim does not match trusted issuer or bound `tid` |
| `TOKEN_EXPIRED` | Token `exp` elapsed (`now >= exp + clock_skew`) |
| `TOKEN_NOT_YET_VALID` | Token `nbf` in future (`now < nbf - clock_skew`) |
| `GROUP_OVERAGE_UNKNOWN` | Group-dependent rule (`required_groups`/`denied_groups`) denied due to unknown membership |
| `GROUP_DENIED` | Known group membership matched `denied_groups` |
| `TOOL_REVOKED_DENIED` | Tool is revoked or blocked-deprecated |
| `TOOL_DRIFT_DENIED` | Schema, description, artifact digest, or server identity mismatch vs `registry.lock.json` |
| `UNCLASSIFIED_DENY` | Tool missing, unregistered, or classified as `UNCLASSIFIED` |
| `ALLOWLIST_DENIED` | Explicit `allow_tools` list (incl. empty `[]`) did not match tool |
| `SCOPE_DENIED` | Missing required scope/role/group (incl. `MUTATING`/`EXTERNAL_EFFECT` with no configured scope) |
| `DATA_ACCESS_DENIED` | `SENSITIVE_READ` missing affirmative data-access grant |
| `ACCESS_MODE_DENIED` | Tool `access_mode` denied by policy or missing `privileged_grant` |
| `DEFAULT_DENY` | Terminal fallthrough denial |
| `BUDGET_EXCEEDED` | Atomic micro-dollar reservation denied across one or more scopes |
| `BUDGET_ARITHMETIC_OVERFLOW` | Checked `i128` intermediate or `i64` narrowing monetary arithmetic overflow |
| `BUDGET_INVALID_TRANSITION` | Illegal reservation state machine transition |
| `BUDGET_SETTLEMENT_CONFLICT` | Duplicate settlement with differing `actual_micro_usd` |
| `KILLSWITCH_ACTIVE` | Matching scope is halted by active killswitch |
| `KILLSWITCH_LEASE_EXPIRED` | Killswitch lease expired (`now_ms >= lease_expires_at_ms`) |
| `APPROVAL_ENVELOPE_INVALID` | Missing/invalid HMAC envelope signature or unknown `kid` |
| `APPROVAL_DIGEST_MISMATCH` | Canonical action digest does not match approval binding |
| `APPROVAL_EXPIRED` | Approval TTL elapsed (`now_ms >= expires_at_ms`) |
| `APPROVAL_REPLAYED` | Approval single-use nonce already consumed |
| `APPROVAL_SOD_VIOLATION` | Approver matches requester/human/owner, or missing required `initiating_human` |
| `APPROVER_UNENTITLED` | Authenticated approver lacks required entitlement at execution time |
| `BYOK_REQUIRED` | Plaintext persistence attempted without injected AEAD/KMS provider outside `Solo/Local` |
| `SQLITE_WAL_UNSAFE` | Unpatched SQLite WAL-reset branch without `single_coordinator=True` or backport attestation |
| `AUDIT_BYOK_REQUIRED` | Audit payload persistence requires injected `BYOKGuard` provider |
| `AUDIT_CAPACITY_EXCEEDED` | Operational telemetry or audit outbox buffer reached bounded capacity |
| `AUDIT_DUPLICATE_EVENT_ID` | Duplicate `event_id` rejected prior to chain append or tombstone handling |
| `AUDIT_INVALID_PAYLOAD` | Erasable audit payload failed strict schema/size/JSON validation |
| `AUDIT_INTEGRITY_FAILED` | Audit chain verification failed prior to destructive erasure or checkpoint |
| `INVALID_ACK` | OTLP HTTP 2xx acknowledgement was malformed, truncated, oversized, or violated `Content-Length` |
| `INIT_INVALID_LEVEL` | `zerostack init` maturity level outside `{0, 1, 2, 3}` |
| `INIT_INVALID_ARG` | `zerostack init` received non-strict argument type |
| `INIT_UNSAFE_PATH` | `zerostack init` rejected `..` traversal or symlink target |
| `INIT_FILE_EXISTS` | `zerostack init` refused to overwrite existing file(s) without `force=True` |
| `MIGRATION_INVALID_ARG` | `zerostack migrate` received non-strict boolean flag |
| `MIGRATION_DB_NOT_FOUND` | Target SQLite database file does not exist |
| `MIGRATION_INTEGRITY_FAILED` | Pre- or post-migration `PRAGMA integrity_check` failed |
| `MIGRATION_BACKUP_FAILED` | Online pre-migration SQLite backup failed verification |
| `MIGRATION_ROW_COUNT_MISMATCH` | Existing v1.1 row counts changed during additive migration |
| `MIGRATION_DATA_LOSS_REFUSED` | Rollback refused because one or more v2.0 tables hold rows |
| `MIGRATION_BACKUP_REQUIRED` | `--force-restore-backup` invoked without `--backup-path` |
| `MIGRATION_BACKUP_NOT_FOUND` | Specified rollback backup file does not exist |
| `MIGRATION_BACKUP_SHA_MISMATCH` | Rollback backup SHA-256 did not match recorded/expected digest |
| `MIGRATION_BACKUP_CORRUPT` | Rollback backup failed `PRAGMA integrity_check` |
| `MIGRATION_UNSAFE_PATH` | Rejected symlinked DB/backup path or `..` traversal |
| `MIGRATION_BACKUP_EXISTS` | Refused to overwrite an existing exclusive backup destination |
| `MIGRATION_BACKUP_SIDECAR_UNSAFE` | Rejected backup carrying adjacent `-wal` or `-shm` sidecar files |
| `MIGRATION_UNSUPPORTED_VERSION` | Unknown, partial, or incompatible schema version rejected |
| `MIGRATION_SQLITE_ERROR` | Wrapped SQLite operational/corruption error during migration |
| `MIGRATION_DB_BUSY` | Could not acquire exclusive SQLite maintenance lock |
