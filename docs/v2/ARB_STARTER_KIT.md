# ZeroStack v2.0.0 — Architecture Review Board (ARB) & InfoSec Starter Kit

Use this starter kit to accelerate enterprise Architecture Review Board (ARB), InfoSec, and procurement reviews. Every statement maps to a **verifiable repository artifact** or explicitly marks customer-operated responsibilities (`externally_attested`).

Generate a live 7-state evidence snapshot for your environment at any time:

```bash
python3 -m zerostack.cli init --level 3 --dir ./zerostack-config --json
python3 -m zerostack.cli arb-report --profile "Enterprise" --config-dir ./zerostack-config --format markdown
```

The report uses the strict 7-state vocabulary: `configured`, `tested`, `externally_attested`, `absent`, `failed`, `stale`, and `unverified`.

---

## Pre-Filled ARB & InfoSec Questionnaire

| Review Area | Control Question | ZeroStack v2.0.0 Evidence & Artifact | Responsibility Split |
| :--- | :--- | :--- | :--- |
| **Supply Chain & Dependencies** | What third-party runtime dependencies are introduced? | **0 third-party Python runtime deps** (AST-verified by `zerostack doctor --json`); explicit locked Rust crate inventories in `sbom/zerostack-v2.0.0.cdx.json` (CycloneDX 1.5) & `.spdx.json` (SPDX 2.3). | Code (`tested`) |
| **Deployment & Identity** | How is the gateway deployed without hardcoded secrets or root access? | `deploy/` (`Dockerfile` `USER 10001:10001`, `docker-compose.yml` `read_only: true` + `no-new-privileges:true`, Helm chart w/ `NetworkPolicy` default-deny egress, Windows `deploy/windows/zerostack-setup.ps1`), `zerostack gateway serve --validate-only`, and [`CLOUD_IDENTITY_AND_PRIVATELINK.md`](CLOUD_IDENTITY_AND_PRIVATELINK.md) (Okta/Entra ID + Bedrock/Azure/Vertex PrivateLink). | Code (`tested`) + Cluster/IdP (`externally_attested`) |
| **Private Networking & Egress** | How is outbound LLM/API egress restricted? | `EgressPolicy` + `PinnedEgressHTTPAdapter` (`HyperGate/hypergate-py/egress_policy.py`) + pinned SSE transport (`make_pinned_sse_stream_transport` in `gateway_v2.py`): default-deny allowlist, single-resolve DNS IP pinning, `::ffff:0:0/96` mapping, redirect abort. | Code (`tested`) + VPC PrivateLink/PSC (`externally_attested`) |
| **Identity & AuthZ** | How are user/tenant scopes enforced on tool calls? | `TokenValidator`, `IdentityContext`, `AuthoritativeEnforcer` (`ZeroMCP/zeromcp-py/zeromcp_identity.py`), `absent_groups_means_empty: false`, tenant binding in `init_scaffold.py`. | Code (`tested`) + Okta/Entra IdP & JWKS (`externally_attested`) |
| **PII & Secret Protection** | How are sensitive tokens protected before LLM calls? | `ThreeRepMasker` (`ZeroLeak/zeroleak-py/zeroleak_v2.py` + `zeroleak-rs`): volatile-RAM vault, Unicode 15.0.0 NFKC + `Cf` provenance masking (`1,112,064 / 0` scalar parity), `zero_disk_leakage=True`, `ZeroGuard` surrogate egress blocking. | Code (`tested`) |
| **Killswitch & Emergency Stop** | How do operators halt runaway agents immediately? | `KillswitchController` / `KillswitchClient` (`ZeroGuard/zeroguard-py/killswitch_v2.py` + `g3_runtime.rs`): monotonic generation, `ks_high_water` restart persistence, authority-expiry lease capping, fail-closed checks. | Code (`tested`) + KMS/signing key custody (`externally_attested`) |
| **Budget & Cost Controls** | Are spend ceilings enforced at the application layer? | `BudgetLedgerV2` (`HyperGate/hypergate-py/budget_v2.py`): atomic integer micro-dollar reservations (`SQLite WAL` + `PostgresBudgetBackend`). **Note:** enforces application authorization ceilings, not a guaranteed maximum vendor invoice. | Code (`tested`) + vendor billing limits (`externally_attested`) |
| **Read-Only Data Access** | How are enterprise SQL databases protected? | `EnterpriseSQLConnector` (`ZeroMCP/zeromcp-py/enterprise_sql_connector.py`): 10 dialects (Snowflake, BigQuery, Databricks, Postgres, Redshift, MySQL, MSSQL, Oracle, DuckDB, SQLite), `93/93` SQLi vectors blocked in gauntlet. | Code (`tested`, defense-in-depth) + least-privilege DB roles (`externally_attested`) |
| **Human-in-the-Loop (HITL)** | How are high-risk actions gated before live execution? | `HITLApprovalStore` (`zerostack/hitl_runtime.py`): separation of duties (SoD), `DRY_RUN=true` 14-day burn-in default at `init --level 2`. | Code (`tested`) + operator policy (`externally_attested`) |
| **Audit Lineage & SIEM** | How are decisions exported to SIEM/observability? | `AuditOutboxV2` (`ZeroLoop/zeroloop-py/audit_outbox_v2.py`, SHA-256 chain) + `OTLPHTTPExporterV2` (`AgentTrace/agenttrace-py/otlp_exporter_v2.py`) + loopback `otel-collector-zerostack-v2.yaml`. | Code (`tested`) + SIEM sink (`externally_attested`) |
| **Sandboxing** | How are headless background workers isolated? | `AgentContainerProfile` (`ZeroGuard/zeroguard-py/sandbox_v2.py`): enforces `--network=none`, `--read-only`, dropped caps, optional gVisor (`runsc`). | Code (`tested`) + Docker/gVisor host (`externally_attested`) |
| **Vulnerability & Patching** | Is there a documented security reporting & patch process? | See [`SECURITY.md`](../../SECURITY.md): private email `jc@creativeuncommonssoftware.com`, 48h ack target, 7-day critical/high remediation target, regression tests on `main`. | Maintainer (`configured`) |
| **Cross-Platform Qualification** | Has v2.0.0 been tested beyond macOS dev laptops? | Verified locally (`darwin arm64`, `135/135` suite tests, `39/39` ZeroGuard+Sprint B tests, `11/11` doctor) and on **Linux `x86_64` + real PostgreSQL** (`Google Colab T4`, `Python 3.13.18`, `7/7` axes, `10/10` Axis 7 batteries incl. `v10_sprint_b_gateway_sse_setup_chaos`, `6/6` standalone suites `0` fails, `30/30` ZeroGuard Hermes Rust parity). Caught & fixed Python 3.13 Unicode `15.1.0` matrix check (`SUPPORTED_UNICODE_VERSIONS` + `exact_rust_unicode_parity` opt-in). | Code (`tested`) |

## Related Normative Documents

- [`docs/v2/CLOUD_IDENTITY_AND_PRIVATELINK.md`](CLOUD_IDENTITY_AND_PRIVATELINK.md)
- [`deploy/`](../../deploy/) (`Dockerfile`, `docker-compose.yml`, Helm chart, Windows setup)
- [`docs/v2/THREAT_MODEL_AND_FAILURE_MATRIX.md`](THREAT_MODEL_AND_FAILURE_MATRIX.md)
- [`docs/v2/CONFORMANCE_SPEC.md`](CONFORMANCE_SPEC.md)
- [`benchmarks/V2_SLA_BENCHMARK_REPORT.md`](../../benchmarks/V2_SLA_BENCHMARK_REPORT.md)
- [`docs/HARNESS_INTEGRATIONS.md`](../HARNESS_INTEGRATIONS.md)
- [`SECURITY.md`](../../SECURITY.md)
