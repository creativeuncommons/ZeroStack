# ZeroStack v2.0 Threat Model & Failure Matrix (Gate G0 — Round 2)

**Status:** Frozen for Gate G0 Round 2 Dual-Model Review (`ADR-018`)  
**Scope:** `ZeroStack`, `ZeroMCP`, `HyperGate`, `ZeroLeak`, `ZeroGuard`, `ZeroLoop`, `AgentTrace`

This document defines the explicit trust boundaries, attacker capabilities, non-goals, component-by-component failure semantics, SQLite durability enforcement, and evidence vocabulary governing ZeroStack v2.0.

---

## 1. Deployment Profiles & Trusted Computing Base (TCB)

| Profile | Network & Runtime | State & Durability | Encryption & Identity | TCB Boundary & Out-of-Scope Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`Solo/Local`** | Loopback (`127.0.0.1`/`::1`) only; single host | SQLite WAL (`synchronous=FULL`, `BEGIN IMMEDIATE`, `fullfsync=ON` on macOS, patched runtime check) | Local/service identity (`internal_zeromcp` `HS256` tokens only); explicit plaintext persistence flag | Host OS, user account, local SQLite files, Python runtime. **Malicious same-user processes are out of scope** (loopback/UID perms do not isolate them). |
| **`Private Sidecar (Loopback/UDS)`** | **Agent container** uses `--network=none --read-only --cap-drop=ALL` + HTTP-over-UDS mounted dir; **sidecar `HyperGate` gateway** keeps restricted provider egress behind a hardened reverse proxy (Envoy/Nginx/ALB) | Single-host SQLite WAL (`synchronous=FULL`, `BEGIN IMMEDIATE`, patched runtime enforced across Python & Rust) | Internal service tokens or injected external IdP verifier; optional injected `BYOKKeyProvider` | Host OS/kernel, container runtime, reverse proxy, UDS directory permissions |
| **`Enterprise Multi-Host VPC`** | Private VPC default-deny egress + hardened reverse proxy + PrivateLink/Service Endpoints + OTel Collector | Managed **PostgreSQL** for authoritative budgets, killswitches, approvals, and mandatory security audit outbox (same DB/transaction) | External IdP asymmetric verifier (`RS256`/`ES256`, issuer/domain pinned, Entra delegated user tokens); required injected AEAD/KMS `BYOKKeyProvider` | VPC network policy, IdP, KMS/HSM, PostgreSQL, reverse proxy, ZeroStack processes |

---

## 2. Trust Boundaries

| Boundary ID | Crossing | Authoritative Control |
| :--- | :--- | :--- |
| **TB-1: Caller → Gateway / SDK** | Untrusted or semi-trusted client requests entering `HyperGate` or `ZeroStackPipeline` | Reverse proxy TLS/framing/limits (prod), trusted-config domain selection, `IdentityContext` validation, immutable policy snapshot, emergency halt check |
| **TB-2: Gateway → LLM Provider** | Outbound inference requests carrying masked prompts and tool schemas | Per-protocol endpoint **AND request-feature/tool-type/header allowlist** (rejecting server-executed tools & remote MCP connectors), `RetentionPolicy` eligibility manifest, `"store": false` injection, `EgressPolicy` IP-pinned SNI/TLS adapter + VPC network policy, independent budget reservation per attempt |
| **TB-3: LLM Response → Caller / Tool** | Untrusted model output, SSE deltas, tool calls, and signed thinking blocks | Structured streaming unmasker (no raw SSE replace), index-correlated bounded per-tool JSON arg restore, untouched thinking/signature blocks, disclosure authorization prior to emitting restored bytes |
| **TB-4: Pipeline → `ZeroMCP` / External Tool** | Tool invocation crossing into local processes or SaaS/warehouse connectors | Default-deny `UNCLASSIFIED_DENY`, admin-assigned 6-tier `access_mode`, `registry.lock.json` digest/identity pin, pre-dispatch outbound egress taint check, authenticated approval envelope + single-use nonce + `approver != requester`/`initiating_human`, least-privilege downstream credentials |
| **TB-5: Pipeline → Persistent Storage & Audit** | Budgets, approvals, journals, outbox, traces, golden eval fixtures | Same-DB atomic pre-dispatch & post-dispatch transactions; `BYOKKeyProvider` AEAD envelope (provider-owned nonce + versioned AAD `(envelope_version, record_type, tenant_id, record_id, key_version)`); volatile `ZeroLeak` vault never silently persisted; separated immutable chain + salted erasable payload table |
| **TB-6: Sandbox Agent ↔ Host Sidecar** | Agent executing inside `--network=none --read-only --cap-drop=ALL` container | Permission-restricted HTTP-over-UDS mount (never Docker socket), per-request auth/authz, no arbitrary `CONNECT` forwarding |
| **TB-7: Admin Control Plane → Runtime** | Policy/model reloads, registry updates, killswitch activation/resume | Authenticated admin plane, monotonic revision/generation numbers (rollback activates prior content under a **fresh higher revision**), atomic immutable snapshot swap |

---

## 3. Attacker Capabilities & Mitigations

| Threat / Attacker | Concrete Capability | Primary Mitigations | Residual Risk / Boundary |
| :--- | :--- | :--- | :--- |
| **Untrusted Prompt / Tool Output Injection** | Embeds instructions, Unicode `Cf` / fullwidth digits / ligatures / homoglyphs, variation selectors, or attempts exfiltration via tool calls | 3-rep `ZeroLeak` masking (`NFKC` then `Cf` strip + segment provenance map), pre-dispatch surrogate egress block, default-deny `allow_tools`, output taint policy | Cross-script homoglyphs, `e\u200b\u0301` post-removal decomposition, variation selectors, `U+034F`, Hangul fillers, and en-dashes/`U+2010` are not fully closed by NFKC+`Cf` alone; allowlists & least-privilege remain mandatory |
| **Compromised / Rug-Pull Tool Server** | Keyword-stuffs descriptions (`HG-SEC-13`), alters schema mid-flight, or changes backend behavior under same schema | Pre-BM25 `ZeroGuard` filtering, `registry.lock.json` schema/description/local-artifact-digest pin, authenticated remote server identity, admin-assigned `access_mode` | Remote servers can still change behavior behind an unchanged schema; downstream RBAC/least-privilege remains mandatory |
| **Provider-Side Tool / MCP Bypass** | Attempts to invoke hosted/server-executed tools or remote MCP connectors via `/v1/messages` or `/v1/chat/completions` | Per-protocol request-field, feature, tool-type, and header allowlist rejecting unreviewed server-side tools | New provider API features stay blocked until explicitly reviewed and allowlisted |
| **Rogue Tenant / Confused Deputy** | Spoofs headers, replays bearer tokens, mixes internal `HS256` with IdP tokens, uses app-only/ID tokens for OBO, abuses Entra group overage or absent `groups`, or traverses unauthorized graph nodes | Trusted-config domain separation; Entra delegated-user enforcement; canonical `(tid, oid)` principal IDs; `groups_state=UNKNOWN` fail-closed on both `required_groups` & `denied_groups` (absent defaults to `UNKNOWN`); tenant-scoped stores; ACL-first graph retrieval; RFC 8693 §4.1 nested `act` + `act.scp` grant nothing | Short-lived bearer tokens remain replayable within `exp` unless bound via mTLS/DPoP or centralized `jti` revocation cache; misconfigured shared downstream credentials can bypass user isolation |
| **Compromised Same-Host Agent Process** | Reads env vars, attempts local opaque script indirection (`ZG-SEC-21`), hits TCP metadata endpoints, or sends arbitrary HTTP requests | Docker `--read-only --cap-drop=ALL --network=none`, HTTP-over-UDS with app-layer auth, no Docker socket mount, no `CONNECT` proxy, `when: run`/`when: write` rules | `CredentialFreeSandbox.audit_environment()` is diagnostic only; mounted files, inherited FDs, or kernel exploits require OS/container isolation |
| **DNS Rebinding / Redirect / Ambient Proxy SSRF** | Returns private/unapproved IP after preflight check, responds with HTTP 30x to internal IP, or hijacks `HTTPS_PROXY` | Single-resolve CIDR check + pinned-IP TLS socket preserving original SNI/cert/`Host`, redirects disabled (zero redirected connection attempts), ambient env proxies disabled | Network-layer VPC default-deny egress is the authoritative control; client-side `EgressPolicy` is defense-in-depth |
| **Token Replay / Arg-Swap / Approval Tampering / Budget Race** | Modifies expiry/approver/nonce, swaps resolved values behind a mutable reference, self-approves via missing `initiating_human`, or races concurrent budgets | HMAC-SHA256 authenticated approval envelope verified before trusting any field; immutable/versioned refs; mandatory `initiating_human` (or registered autonomous owner) outside Solo; atomic same-DB pre-dispatch nonce consume + `RESERVED -> DISPATCHED` + checked `i128` micro-dollars | Uncertain external side effects (timeout post-dispatch) enter `UNKNOWN_OUTCOME` and require reconciliation; local WAL alone cannot guarantee external exactly-once |
| **Config Tampering / Malformed Reload** | Pushes invalid `policy.json`/`models.json` hoping for fail-open fallback | Validated immutable config snapshots, monotonic revisions, authenticated activation, atomic swap (rollback uses fresh higher revision) | Host root compromise can replace binaries/config on disk |
| **Audit Log Tampering / Drop** | Floods telemetry queue to drop security records or rewrites local unkeyed hash chain | Mandatory same-DB transactional security outbox (fail closed on pre-dispatch write error) separated from fail-open operational telemetry; external checkpoint anchoring contract | Without external checkpoint anchoring, an attacker with full DB write access can recompute an unkeyed SHA-256 chain from genesis; erasable payload separation alone does not guarantee deletion across backups/exports |

---

## 4. Explicit Non-Goals (Out of Scope for v2.0)

1. Defending against a compromised host OS kernel, hypervisor, or root/SYSTEM administrator (or adversarial same-user processes in `Solo/Local`).
2. Defending against physical memory extraction or cold-boot attacks against volatile `ZeroLeak` RAM vaults.
3. Independently verifying or enforcing contractual data deletion inside an authorized external LLM vendor's cloud.
4. Providing unilateral cryptographic non-repudiation via shared-secret HMAC-SHA256 receipts or approval envelopes.
5. Guaranteeing exact upstream vendor invoice caps when provider usage metadata is missing or pricing changes retroactively (ZeroStack enforces application authorization ceilings).
6. Securing direct public internet exposure of Python's `http.server` backend without a hardened reverse proxy.
7. Eliminating `ZG-SEC-21` (opaque local scripts) via static argv inspection alone without OS/container isolation.
8. Guaranteeing full GDPR/regulatory erasure compliance solely via payload separation without backup/export/retention procedures.

---

## 5. Failure Matrix (Fail-Closed vs. Fail-Open)

| Dependency / Failure Condition | Affected Component | Mode | Exact Behavior |
| :--- | :--- | :---: | :--- |
| External IdP / JWKS unreachable (cache valid) | `OBOTokenValidator` | **Bounded Grace** | Use cached JWKS strictly until bounded TTL expires; never accept unverified tokens |
| External IdP / JWKS unreachable (cache expired) | `OBOTokenValidator` | **FAIL-CLOSED** | Reject request (`401`/`403`) |
| External token uses `alg: none`, `HS256`, unknown `crit`, ID/app-only token for OBO | `OBOTokenValidator` | **FAIL-CLOSED** | Reject request (`401`); log security audit event |
| Entra ID group overage OR absent `groups` (without issuer override) on `required_groups`/`denied_groups` rule | `IdentityContext` / `ZeroGuard` | **FAIL-CLOSED** | Mark groups `UNKNOWN`; deny even if independent role-allow matches; permit unrelated non-group rules |
| `BYOKKeyProvider` missing/unhealthy when BYOK required (or AEAD decrypt failure) | `ZeroLoop` / `AgentTrace` / Outbox / Approvals | **FAIL-CLOSED** | Refuse protected persistence/startup or reject corrupted record; never fall back to plaintext or HMAC "encryption" |
| Killswitch control store unreachable (within monotonic lease) | Policy Enforcement | **Bounded Grace** | Honor last verified monotonic generation until monotonic lease expires |
| Killswitch lease expired (`now_ms >= lease_expires_at_ms`) or unverified after restart | Policy Enforcement | **FAIL-CLOSED** | Deny sensitive, mutating, and ordinary `VERIFIED_READ` ops; allow `ALLOW_DEGRADED` **only** for `is_authorized_health_check == true` non-sensitive checks |
| Malformed `policy.json` / `models.json` / `registry.lock.json` on reload | Config Loader | **FAIL-CLOSED** | Reject new snapshot, keep previous valid immutable snapshot (or refuse startup if none) |
| Unknown / unregistered / `UNCLASSIFIED` tool called (live or dry-run) | `ToolRegistry` / `ZeroGuard` | **FAIL-CLOSED** | Deny (`UNCLASSIFIED_DENY`) |
| `RetentionPolicy` attestation expired, unallowlisted endpoint, or server-executed tool field | `HyperGate` | **FAIL-CLOSED** | Reject request (`403`/`400`) before outbound connection |
| `EgressPolicy` DNS returns any IP outside allowed CIDRs | `EgressPolicy` | **FAIL-CLOSED** | Abort before TCP/TLS/HTTP connection is attempted |
| Upstream returns HTTP 30x redirect | `EgressPolicy` | **FAIL-CLOSED** | Abort after initial response; guarantee **zero** redirected connection attempts |
| `BudgetLedger` upper bound unavailable or `i128` overflow (hard-ceiling mode) | `BudgetLedger` v2 | **FAIL-CLOSED** | Deny request (`429`); callers cannot downgrade policy-mandated hard-ceiling mode |
| SQLite unpatched for WAL-reset race on authoritative concurrent WAL store | `BudgetLedger` / HITL / Outbox | **FAIL-CLOSED** | Refuse authoritative concurrent WAL operation unless verified patched (`>=3.51.3`, `3.50.x>=3.50.7`, `3.44.x>=3.44.6`), verified vendor backport, or **strict serialization of all writes AND checkpoints** across every connection, process, and runtime sharing the DB |
| SQLite / Postgres lock timeout on pre-dispatch reservation/approval/outbox TX | Pre-Dispatch TX | **FAIL-CLOSED** | Return bounded overload error (`503`/`429`); do not dispatch |
| Mandatory security audit outbox write fails / disk full (pre-dispatch) | Audit Outbox | **FAIL-CLOSED** | Block protected operation (`503`); emit stderr diagnostic |
| Mandatory security audit outbox write fails (post-dispatch) | Audit Outbox | **RECOVERY** | Enter reconciliation/recovery queue; cannot retroactively undo already-executed external op |
| Operational telemetry / OTLP Collector unreachable, queue full, or `partial_success` rejection | `AgentTrace` / OTLP | **FAIL-OPEN** | Drop/quarantine rejected records (do **not** retry `partial_success` rejected items), increment observable counters, never block hot path |
| `ZeroLeak` normalization provenance ambiguous | `ZeroLeak` | **FAIL-CLOSED** | Expand to enclosing original segment, or redact enclosing field / reject if unsafe |
| Incomplete / malformed streamed tool-call JSON | `StreamingUnmasker` | **FAIL-CLOSED** | Do not emit partially unmasked or unparseable JSON; fail tool call before execution |
| Invalid / tampered HITL approval envelope HMAC or unknown `kid` | HITL Executor | **FAIL-CLOSED** | Always reject unconditionally with `APPROVAL_ENVELOPE_INVALID` before trusting any approval field |
| Multi-day HITL approval missing volatile `ZeroLeak` mapping (after successful envelope authentication) | HITL Executor | **FAIL-CLOSED** | Expire/deny unless configured for immutable authorized re-acquisition or BYOK-encrypted payload |
| External tool/provider timeout or stream abort **after** dispatch | `ZeroLoop` / `BudgetLedger` | **UNCERTAIN → HOLD** | Hold `UNKNOWN_OUTCOME` (preserve budget liability & execution intent); require reconciliation before retry |

---

## 6. SQLite Runtime & Durability Enforcement

- **Authoritative Single-Host SQLite Rules** (budgets, approvals, mandatory security outbox — all inside **one** SQLite file per deployment scope; never cross-file `ATTACH` for atomic guarantees):
  - `PRAGMA journal_mode=WAL;`
  - `PRAGMA synchronous=FULL;`
  - `PRAGMA fullfsync=ON;` on macOS for power-loss durability.
  - `BEGIN IMMEDIATE` for all reservation, approval-consumption, and outbox-intent transactions (preventing deferred read-to-write upgrade deadlocks).
  - Explicit bounded `busy_timeout` (e.g., `250 ms`–`500 ms` with explicit overload error, never Python's default `5000 ms` stall).
- **WAL-Reset Race Enforcement (Python AND Rust-linked SQLite):**
  - Patched predicate: **`(major, minor, patch) >= (3, 51, 3)` OR `(major, minor) == (3, 50) and patch >= 7` OR `(major, minor) == (3, 44) and patch >= 6`** (never a naive `>= 3.44.6`, because `3.45.1` falls inside the affected range unless separately vendor-backported).
  - On affected runtimes (including current dev host `3.45.1`), authoritative concurrent WAL stores MUST **refuse startup** unless a verified vendor backport is attested **OR all writes and checkpoints across every connection, process, and runtime sharing the database are strictly serialized** under one coordinator.
- **Multi-Host Mandate:** Multi-host authoritative budgets, killswitches, approvals, and mandatory security audit outboxes MUST use **PostgreSQL** in a single shared database transaction.

---

## 7. Claims & Evidence Vocabulary (`zerostack arb-report`)

Every control reported in `zerostack arb-report`, docs, and CLI receipts MUST carry exactly one of **seven** honest states:

| State | Meaning |
| :--- | :--- |
| **`configured`** | Declared in config/code without automated proof in this environment |
| **`tested`** | Verified by reproducible automated tests executed in the current CI/host run (timestamp + test ID) |
| **`externally_attested`** | Grounded in an external signed artifact, contract, or third-party infrastructure audit with owner & expiry |
| **`absent`** | Control is not configured or not present in this deployment profile |
| **`failed`** | Automated test or runtime check executed and failed |
| **`stale`** | Previous `tested` or `externally_attested` evidence has passed its expiry window |
| **`unverified`** | Control is referenced, but automated verification could not run (e.g., missing live IdP/KMS) |

Never label a `configured` or `tested` item as `externally_attested`, and never use the word "proof" for a client-side guard that depends on external network/cloud configuration.
