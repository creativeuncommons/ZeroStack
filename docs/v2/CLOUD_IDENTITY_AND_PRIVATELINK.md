# Enterprise Cloud Identity, PrivateLink, Native Cloud Auth & Secrets Recipes (`v2.1.0`)

Secret-free configuration templates for wiring **ZeroStack `v2.1.0`** into enterprise identity providers, native cloud LLM authentication (**AWS Bedrock SigV4 + binary event-stream**, **Azure OpenAI**, **Google Vertex AI OAuth2**), private networking endpoints, and external secret managers. All values use `${ENV_VAR}` placeholders — never commit real keys or tenant IDs.

---

## 1. Okta & Microsoft Entra ID (`identity_profile.json`)

> **Entra OBO Boundary (Honest Scope):** ZeroStack **validates** incoming Okta and Microsoft Entra ID JWTs (RS256/ES256 signatures via optional `[enterprise]` `JWKSExternalVerifier` with TTL caching, key rotation, and stale-cache grace; `scp` supported as **either** RFC 6749 space-delimited string **or** Okta JSON array; `has_entra_group_overage()` detection). Performing the upstream OAuth 2.0 **On-Behalf-Of (`urn:ietf:params:oauth:grant-type:jwt-bearer`) token exchange** against Entra ID happens in your upstream API/gateway caller (`externally_attested`).

### A. Okta OIDC / JWKS (Supports JSON-Array `scp`)

```json
{
  "schema_version": 1,
  "absent_groups_means_empty": false,
  "trust_domains": {
    "external_idp": {
      "allowed_algs": ["RS256", "ES256"],
      "iss": "https://${OKTA_DOMAIN}/oauth2/${OKTA_AUTH_SERVER_ID}",
      "aud": "${ZEROSTACK_GATEWAY_AUDIENCE}",
      "tenant_id": "${TENANT_ID}",
      "jwks_url": "https://${OKTA_DOMAIN}/oauth2/${OKTA_AUTH_SERVER_ID}/v1/keys",
      "require_delegated_user": true
    }
  }
}
```

### B. Microsoft Entra ID (On-Behalf-Of / Delegated Claims)

```json
{
  "schema_version": 1,
  "absent_groups_means_empty": false,
  "trust_domains": {
    "external_idp": {
      "allowed_algs": ["RS256"],
      "iss": "https://login.microsoftonline.com/${ENTRA_TENANT_ID}/v2.0",
      "aud": "${ZEROSTACK_ENTRA_CLIENT_ID}",
      "tenant_id": "${ENTRA_TENANT_ID}",
      "jwks_url": "https://login.microsoftonline.com/${ENTRA_TENANT_ID}/discovery/v2.0/keys",
      "require_delegated_user": true
    }
  }
}
```

> **Entra v2.0 `aud` Note:** For Entra ID **v2.0** access tokens, `aud` is normally the bare application (client) ID GUID (`${ZEROSTACK_ENTRA_CLIENT_ID}`), whereas v1.0 tokens may emit `api://${ZEROSTACK_ENTRA_APP_ID}`. Match `aud` exactly to your configured App Registration `accessTokenAcceptedVersion` (`2`).

> **Fail-Closed Group Semantics:** Keep `absent_groups_means_empty: false` so tokens missing an expected `groups` claim (e.g., Entra group overage) never silently downgrade to empty-set bypasses or default-allow behavior.

---

## 2. Native Cloud Provider Auth (`cloud_auth.py`, Pure Stdlib Core)

ZeroStack `v2.1.0` ships built-in, zero-dependency provider authentication in `HyperGate/hypergate-py/cloud_auth.py`:

| Provider | Auth Mechanism | Streaming Support |
| :--- | :--- | :--- |
| **AWS Bedrock** | Native **AWS SigV4** (`sign_aws_sigv4_headers`) using env/STS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION`). | CRC32-verified **AWS binary event-stream** (`encode_aws_eventstream_frame`, `parse_aws_eventstream_chunks`) for `/converse-stream`. |
| **Azure OpenAI** | `api-key` or bearer Entra token (`build_azure_openai_headers`) with strict `api-version` validation (`validate_azure_api_version`). | Incremental `Transfer-Encoding: chunked` SSE on `/openai/deployments/<dep>/(chat/completions\|responses)?api-version=...`. |
| **Google Vertex AI** | `VertexOAuthTokenProvider`: static token/env, GCE Metadata Server (`http://169.254.169.254`), or Service Account RS256 JWT (lazy `cryptography` from `[enterprise]` extra). | Incremental chunked SSE via pinned `EgressPolicy`. |

## 3. Private Networking (`egress_policy.json`)

Pair `EgressPolicy` client-side DNS pinning with network-layer VPC default-deny egress (`NetworkPolicy` in `deploy/helm/zerostack/templates/networkpolicy.yaml`).

| Cloud Provider | Host Pattern | Private Networking Mechanism |
| :--- | :--- | :--- |
| **AWS Bedrock PrivateLink** | `bedrock-runtime.${AWS_REGION}.amazonaws.com` | VPC Interface Endpoint (`com.amazonaws.${AWS_REGION}.bedrock-runtime`) |
| **Azure OpenAI Private Endpoint** | `${AZURE_OPENAI_RESOURCE}.openai.azure.com` | Azure Private Link + Private DNS Zone (`privatelink.openai.azure.com`) |
| **Google Vertex AI PSC** | `${GCP_REGION}-aiplatform.googleapis.com` | Private Service Connect (PSC) endpoint |

```json
{
  "schema_version": 1,
  "default_action": "DENY",
  "allow_redirects": false,
  "ignore_env_proxies": true,
  "rules": [
    {
      "allowed_hosts": ["bedrock-runtime.${AWS_REGION}.amazonaws.com"],
      "allowed_ports": [443],
      "allowed_cidrs": ["${VPC_PRIVATELINK_CIDR}"]
    },
    {
      "allowed_hosts": ["${AZURE_OPENAI_RESOURCE}.openai.azure.com"],
      "allowed_ports": [443],
      "allowed_cidrs": ["${AZURE_PRIVATE_ENDPOINT_CIDR}"]
    },
    {
      "allowed_hosts": ["${GCP_REGION}-aiplatform.googleapis.com", "oauth2.googleapis.com"],
      "allowed_ports": [443],
      "allowed_cidrs": ["${GCP_PSC_ENDPOINT_CIDR}"]
    },
    {
      "allowed_hosts": ["login.microsoftonline.com", "${OKTA_DOMAIN}"],
      "allowed_ports": [443],
      "allowed_cidrs": ["${IDP_APPROVED_CIDR}"]
    }
  ]
}
```

Validate resolved placeholders before starting the gateway:

```bash
python3 -m zerostack.cli gateway serve --config-dir ./zerostack-config --validate-only --json
```

---

## 3. External Secrets Injection (AWS Secrets Manager / Azure Key Vault / Vault)

ZeroStack intentionally avoids importing cloud vendor SDKs to preserve its **0 third-party Python dependency** boundary. Inject secrets at container/process startup via your platform's native agent or CSI driver:

- **AWS Secrets Manager:** ECS task `secrets:` or EKS Secrets Store CSI Driver mapping `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `ZEROMCP_AUTH_SECRET`, and `ZEROSTACK_POSTGRES_DSN` into environment variables.
- **Azure Key Vault:** AKS Secrets Store CSI Driver (`provider: azure`) syncing into `zerostack-runtime-secrets` referenced by `deploy/helm/zerostack/values.yaml`.
- **HashiCorp Vault:** Vault Agent Injector rendering env vars into tmpfs (`/vault/secrets/env`) sourced before launching `zerostack gateway serve`.

## Boundary Notice

ZeroStack enforces application-level header sanitization, DNS IP pinning, identity policy checks, and fail-closed startup validation. Enterprise cloud networking (PrivateLink/PSC), KMS key custody, IdP MFA/conditional access, and formal compliance attestations remain customer-operated controls (`externally_attested` in `zerostack arb-report`).
