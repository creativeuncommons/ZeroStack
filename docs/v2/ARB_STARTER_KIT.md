# ZeroStack v2.1.0 — Architecture Review Board (ARB) & InfoSec Starter Kit

Use this starter kit to accelerate enterprise Architecture Review Board (ARB), InfoSec, and procurement reviews. Every statement maps to a **verifiable repository artifact** or explicitly marks customer-operated responsibilities (`externally_attested`).

Generate a live 7-state evidence snapshot for your environment at any time:

```bash
python3 -m zerostack.cli init --level 3 --dir ./zerostack-config --json
python3 -m zerostack.cli arb-report --profile "Enterprise Multi-Host VPC" --config-dir ./zerostack-config --format markdown
```

The report uses the strict 7-state vocabulary: `configured`, `tested`, `externally_attested`, `absent`, `failed`, `stale`, and `unverified`.

---

## Pre-Filled ARB & InfoSec Questionnaire

| Review Area | Control Question | ZeroStack v2.1.0 Evidence & Artifact | Responsibility Split |
| :--- | :--- | :--- | :--- |
| **Supply Chain & Dependencies** | What third-party runtime dependencies are introduced? | **0 third-party Python runtime deps in core** (AST-verified by `zerostack doctor --json`; optional `[enterprise]` extra for `cryptography>=42.0` + `psycopg[binary,pool]>=3.2`); explicit locked Rust crate inventories in `sbom/zerostack-v2.1.0.cdx.json` (CycloneDX 1.5) & `.spdx.json` (SPDX 2.3). | Code (`tested`) |
| **Deployment & Identity** | How is the gateway deployed without hardcoded secrets or root access? | Multi-stage `deploy/Dockerfile` (`base` = 0-dep stdlib, `enterprise` = `cryptography==44.0.2`+`psycopg[binary,pool]==3.2.6`; `USER 10001:10001`), dual-network `docker-compose.yml` (`target: enterprise`, `read_only: true`, `no-new-privileges:true`), Helm chart w/ `int64`-safe `configmap-gateway.yaml` + probes + `NetworkPolicy` default-deny egress, Windows `deploy/windows/zerostack-setup.ps1`, `ghcr.io/creativeuncommons/zerostack:v2.1.0-enterprise` (and `:v2.1.0` `base` image), and [`CLOUD_IDENTITY_AND_PRIVATELINK.md`](CLOUD_IDENTITY_AND_PRIVATELINK.md) (native AWS SigV4, Azure OpenAI, Vertex OAuth2, Okta/Entra JWKS). | Code (`tested`) + Cluster/IdP (`externally_attested`) |
| **Private Networking & Egress** | How is outbound LLM/API egress restricted? | `EgressPolicy` + `PinnedEgressHTTPAdapter` (`HyperGate/hypergate-py/egress_policy.py`) + incremental chunked SSE transport (`request_stream()`, `make_pinned_sse_stream_transport`): default-deny allowlist, single-resolve DNS IP pinning, `::ffff:0:0/96` mapping, redirect abort, optional `ca_bundle`. | Code (`tested`) + VPC PrivateLink/PSC (`externally_attested`) |
| **Identity & AuthZ** | How are user/tenant scopes enforced on tool calls? | `TokenValidator`, `IdentityContext`, `AuthoritativeEnforcer` (`ZeroMCP/zeromcp-py/zeromcp_identity.py`), Okta JSON-array & string `scp`, optional `JWKSExternalVerifier` (`RS256`/`ES256`, rotation + stale grace + Entra group-overage check), `absent_groups_means_empty: false`, tenant binding in `init_scaffold.py`. | Code (`tested`) + Okta/Entra IdP & OBO exchange (`externally_attested`) |
| **PII & Secret Protection** | How are sensitive tokens protected before LLM calls? | `ThreeRepMasker` (`ZeroLeak/zeroleak-py/zeroleak_v2.py` + `zeroleak-rs`): volatile-RAM vault, Unicode 13.0–15.1 compatibility (`exact_rust_unicode_parity` opt-in), `zero_disk_leakage=True`, optional `AESGCMBYOKProvider`, `ZeroGuard` fail-closed surrogate egress blocking (Python & Rust `setup` parity; `ZEROGUARD=0` bypass disabled by default). | Code (`tested`) |
| **Killswitch & Emergency Stop** | How do operators halt runaway agents immediately? | `KillswitchController` / `KillswitchClient` (`ZeroGuard/zeroguard-py/killswitch_v2.py` + `g3_runtime.rs`): monotonic generation, `ks_high_water` restart persistence, authority-expiry lease capping, fail-closed checks. | Code (`tested`) + KMS/signing key custody (`externally_attested`) |
| **Budget & Cost Controls** | Are spend ceilings enforced at the application layer? | `BudgetLedgerV2` (`HyperGate/hypergate-py/budget_v2.py`): atomic integer micro-dollar reservations (`SQLite WAL` + **bounded pooled `PostgresBudgetBackend` `pool_max_size=32`** verified up to `64` concurrent workers w/ `0` errors & `100%` balance conservation). **Note:** enforces application authorization ceilings, not a guaranteed maximum vendor invoice. | Code (`tested`) + vendor billing limits (`externally_attested`) |
| **Read-Only Data Access** | How are enterprise SQL databases protected? | `EnterpriseSQLConnector` (`ZeroMCP/zeromcp-py/enterprise_sql_connector.py`): 10 dialects, context-aware read-only analytics (allows `REPLACE(...)`/`GET(...)` calls & `QUERY`/`RELEASE`/`START` identifiers while blocking `REPLACE INTO`/`START TRANSACTION`/`RELEASE SAVEPOINT`), Snowflake HTTP `202` async polling, `93/93` SQLi vectors blocked in gauntlet. | Code (`tested`, defense-in-depth) + least-privilege DB roles (`externally_attested`) |
| **Human-in-the-Loop (HITL)** | How are high-risk actions gated before live execution? | `HITLApprovalStore` (`zerostack/hitl_runtime.py`): separation of duties (SoD), `DRY_RUN=true` 14-day burn-in default at `init --level 2`. | Code (`tested`) + operator policy (`externally_attested`) |
| **Audit Lineage & SIEM** | How are decisions exported to SIEM/observability? | `AuditOutboxV2` (`ZeroLoop/zeroloop-py/audit_outbox_v2.py`, SHA-256 chain) + `OTLPHTTPExporterV2` (`AgentTrace/agenttrace-py/otlp_exporter_v2.py`) + loopback `otel-collector-zerostack-v2.yaml` + reconnect-safe `PostgresTelemetryAdapter`. | Code (`tested`) + SIEM sink (`externally_attested`) |
| **Sandboxing** | How are headless background workers isolated? | `AgentContainerProfile` (`ZeroGuard/zeroguard-py/sandbox_v2.py`): enforces `--network=none`, `--read-only`, dropped caps, optional gVisor (`runsc`). | Code (`tested`) + Docker/gVisor host (`externally_attested`) |
| **Vulnerability & Patching** | Is there a documented security reporting & patch process? | See [`SECURITY.md`](../../SECURITY.md): private email `jc@creativeuncommonssoftware.com`, 48h ack target, 7-day critical/high remediation target, regression tests on `main`. | Maintainer (`configured`) |
| **Cross-Platform Qualification** | Has v2.1.0 been tested beyond macOS dev laptops? | Verified locally (`darwin arm64`, `151/151` suite tests, `31/31` ZeroGuard tests, `11/11` doctor, `6/6` API drift, composite `p50=0.879 ms / p95=1.589 ms`, clean-venv single-wheel `--no-deps` install), cross-platform GitHub Actions CI (`ZeroGuard` `8/8` GREEN; `ZeroLeak` `7/7` GREEN; `ZeroLoop` `7/7` GREEN; `ZeroStack` Ubuntu py3.10–3.13, Windows py3.12, Rust `--locked`, wheel smoke, Docker Compose + Helm lint ALL GREEN), and clean-SHA **Linux `x86_64` + real PostgreSQL** (`Google Colab T4`, `Python 3.13.18`, `git_sha=83ac234`, `git_dirty=false`, `7/7` axes PASS, **`11/11`** Axis 7 batteries, `93/93` SQLi blocked, `6/6` standalone suites `0` fails, warm middleware `p50=21.925 ms / p95=32.177 ms`, pooled PG `pool_max_size=32` `1/8/32/64w` `pool_timeouts=0` & `0` errors & `100%` conserved, Tier 4 HTTP `p50=12.549 ms` & chunked SSE TTFT `p50=8.343 ms`). | Code (`tested`) |

## Related Normative Documents

- [`docs/v2/CLOUD_IDENTITY_AND_PRIVATELINK.md`](CLOUD_IDENTITY_AND_PRIVATELINK.md)
- [`deploy/`](../../deploy/) (`Dockerfile`, `docker-compose.yml`, Helm chart, Windows setup)
- [`docs/v2/THREAT_MODEL_AND_FAILURE_MATRIX.md`](THREAT_MODEL_AND_FAILURE_MATRIX.md)
- [`docs/v2/CONFORMANCE_SPEC.md`](CONFORMANCE_SPEC.md)
- [`benchmarks/V2_SLA_BENCHMARK_REPORT.md`](../../benchmarks/V2_SLA_BENCHMARK_REPORT.md)
- [`docs/HARNESS_INTEGRATIONS.md`](../HARNESS_INTEGRATIONS.md)
- [`SECURITY.md`](../../SECURITY.md)
