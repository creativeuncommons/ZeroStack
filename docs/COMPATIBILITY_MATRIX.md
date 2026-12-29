# ZeroStack `v2.1.0` — Versioned Compatibility & Qualification Matrix

Explicit separation between **CI-tested live**, **protocol-fixture / unit tested**, **documented recipe**, and **customer-acceptance required (`unverified` until customer attests in their own environment)**.

---

## 1. Operating Systems & Runtimes

| Platform / Runtime | Status | Evidence |
| :--- | :---: | :--- |
| **Ubuntu Linux `x86_64` (Python 3.10–3.13)** | **CI-Tested Live** | GitHub Actions `conformance-audit` + `enterprise-integration` (real PG 16 + `--require-hashes`) + `docker-and-helm` (`kind` Helm install) |
| **Linux `x86_64` + NVIDIA T4 + Real PostgreSQL** | **Gauntlet-Tested Live** | Clean-SHA Colab T4 7-axis gauntlet (`dd0e100`, `soak=181.39s`, `19/19` security batteries, `pool_max_size=32`, concurrent HTTP/SSE, `ZEROSTACK_GAUNTLET_REMOTE_RC=0`, `overall_passed=true`) |
| **Windows `x86_64` (Python 3.10–3.12)** | **CI-Tested Live** | GitHub Actions `ZeroGuard`, `ZeroLeak`, `ZeroLoop`, `ZeroStack` (incl. `msvcrt` lock & symlink-safe `ASTCodeGraph`) |
| **macOS `arm64` (Python 3.12)** | **Locally Verified + CI Matrix** | Local 1,000-iter benchmark + 4-tier SLA + `zerostack-check`; GitHub Actions `macos-latest` matrix configured |
| **Linux `aarch64` (`arm64`)** | **Release Build + Smoke** | `release.yml` native `ubuntu-24.04-arm` binary build/smoke + multi-arch GHCR `linux/arm64` |
| **macOS `x86_64`** | **Cross-Build** | `release.yml` cross-compiled release binary (no runtime smoke on `arm64` runner) |

---

## 2. Coding Harnesses, MCP Clients & Agent Frameworks

| Harness / Framework | Integration Surface | Qualification Status |
| :--- | :--- | :---: |
| **Nous Research Hermes Agent** | Native `--harness hermes` hooks (Py + Rust) + Python plugin + `mcp_servers:` | **CI-Tested Live** (`test_zeroguard.py` Python + Rust parity) |
| **Claude Code** | Native `--harness claude` + `/v1/messages?beta=true` gateway SSE | **Protocol-Fixture Tested** |
| **OpenAI Codex CLI** | Native `--harness codex` + `/v1/responses` gateway SSE | **Protocol-Fixture Tested** |
| **Google Antigravity** | Native `--harness antigravity` (`.agents/hooks.json`) + `PostInvocation` | **CI-Tested Live** (`test_zeroguard.py`) |
| **Cursor / Windsurf / Cline / Claude Desktop / VS Code** | `ZeroMCP` stdio MCP server (`2024-11-05`) | **Documented Recipe** |
| **OpenAI / Anthropic Python SDKs** | `wrap_openai()` (`chat.completions` + `responses` sync/async/streaming) / `wrap_anthropic()` | **CI-Tested (Mocked SDK)** + Live Colab `qwen2.5:3b` |
| **LangChain / LangGraph / CrewAI / AutoGen / ADK / PydanticAI** | Pre-wire `ThreeRepMasker` + `ZeroGuardEngine` + `ZeroMCP` | **Documented Recipe** |

---

## 3. Data Infrastructure & Budget Backends

| Backend | Mode | Qualification Status |
| :--- | :--- | :---: |
| **SQLite WAL (`>= 3.35`)** | Single-coordinator only (`single_coordinator=True`) | **CI-Tested Live** (`FULL` fsync + `SIGKILL` chaos + 3-min soak) |
| **PostgreSQL 16 (`psycopg[binary,pool]`)** | Multi-host bounded pool (`pool_max_size=32`, `POOL_TIMEOUT`) | **CI-Tested Live** (multi-instance pools + `64w` contention + special-char password Compose) |
| **Snowflake SQL REST API (`202` async polling)** | Read-only SQL + ZeroLeak masking | **Protocol-Fixture Tested** (`93/93` SQLi corpus) |
| **BigQuery / Databricks / Redshift / MSSQL / Oracle / MySQL / DuckDB** | Lexical read-only validation + PEP-249 adapter | **Protocol-Fixture Tested** (pair with least-privilege DB roles — `unverified` in customer DB) |

---

## 4. Cloud LLM Providers, Identity Providers & SIEM

| Integration | Built-In Support | Qualification Status |
| :--- | :--- | :---: |
| **Direct OpenAI / Anthropic APIs** | ZDR `store=False`, chunked SSE, split-chunk unmasking | **Protocol-Fixture Tested** (paid live account: `unverified` until customer attests) |
| **AWS Bedrock (`converse` / `converse-stream`)** | SigV4 + `AWSCredentialsProvider` + CRC32 event-stream + split unmask (normalized downstream to SSE) | **Protocol-Fixture Tested** (paid AWS account & PrivateLink: `unverified`) |
| **Azure OpenAI** | `api-version` validation, `api-key` or Entra bearer, ZDR `store=False` + `[DONE]` + split unmask | **Protocol-Fixture Tested** (paid Azure account & Private Endpoint: `unverified`) |
| **Google Vertex AI** | `VertexOAuthTokenProvider` (env/metadata/SA JWT via `egress_adapter`) + SSE + split unmask | **Protocol-Fixture Tested** (paid GCP account & PSC: `unverified`) |
| **Okta / Microsoft Entra ID JWKS (`RS256`/`ES256`)** | `IssuerProfile` + `JWKSExternalVerifier` (`stale_grace_s` fail-closed, `use`/`alg` filter) | **CI-Tested (Synthetic Issuer)** (`cryptography`; customer tenant OBO: `unverified`) |
| **Kubernetes Helm + NetworkPolicy** | Required ZDR timestamps, durable PG/PVC guard, `Recreate` strategy, `0.0.0.0/0` block, OTel `traces`+`logs` | **CI-Tested Live (`kind`, OTel+PVC)**; HA PG render template-tested; EKS/GKE/AKS: `unverified` |
| **OTLP/HTTP SIEM (Splunk / Datadog / Sentinel / Langfuse)** | `OTLPHTTPExporterV2` + `OutboxOTLPRelay` | **Protocol-Fixture Tested** (customer SIEM sink: `unverified`) |
