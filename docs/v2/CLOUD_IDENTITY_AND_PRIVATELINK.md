# Enterprise Cloud Identity, PrivateLink & Secrets Injection Recipes (`v2.0.0`)

Secret-free configuration templates for wiring **ZeroStack `v2.0.0`** into enterprise identity providers, private networking endpoints, and external secret managers. All values use `${ENV_VAR}` placeholders — never commit real keys or tenant IDs.

---

## 1. Okta & Microsoft Entra ID (`identity_profile.json`)

### A. Okta OIDC / JWKS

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
      "aud": "api://${ZEROSTACK_ENTRA_APP_ID}",
      "tenant_id": "${ENTRA_TENANT_ID}",
      "jwks_url": "https://login.microsoftonline.com/${ENTRA_TENANT_ID}/discovery/v2.0/keys",
      "require_delegated_user": true
    }
  }
}
```

> **Fail-Closed Group Semantics:** Keep `absent_groups_means_empty: false` so tokens missing an expected `groups` claim (e.g., Entra group overage) never silently downgrade to empty-set bypasses or default-allow behavior.

---

## 2. Private Networking (`egress_policy.json`)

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
      "allowed_hosts": ["${GCP_REGION}-aiplatform.googleapis.com"],
      "allowed_ports": [443],
      "allowed_cidrs": ["${GCP_PSC_ENDPOINT_CIDR}"]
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
