# Credential brokering

The SOC resolves provider credentials after a durable authorization claim and a recheck of the agent, session and policy. The LLM gateway and the read-only store catalogue use an execution lease bound to their exact operator-configured HTTPS endpoint and scope. Agents present only their SOC credentials. Provider lookup and HTTPS requests run outside SQLite write transactions.

## Configure provider access

| Scope | Enable and select destination | Reference |
| --- | --- | --- |
| `llm.inference` | `SOC_ENABLE_EXTERNAL_LLM=1`, `SOC_LLM_UPSTREAM_URL` ending in `/chat/completions`, and `SOC_LLM_UPSTREAM_MODEL` | `SOC_LLM_SECRET_REF` |
| `llm.analyst` | Native `SOC_ENABLE_EXTERNAL_ANALYST=1` with the same configured endpoint and model | `SOC_ANALYST_LLM_SECRET_REF` |
| `catalogue.read` | `SOC_CATALOGUE_URL` on the authorized store host | `SOC_CATALOGUE_SECRET_REF` |

Configure a reference as `env:VARIABLE_NAME` or `file:/absolute/path` on the SOC host. The value at that location is a JSON envelope with exactly four fields. The following illustrates its format with a deliberately expired placeholder.

```json
{
  "token": "provider-issued-read-only-catalogue-token",
  "scope": "catalogue.read",
  "audience": "https://catalogue.example/v1/item",
  "expires_at": 0
}
```

Use the actual expiration from the issuer as a UTC Unix timestamp in seconds. The audience must match the configured endpoint exactly. Configure a token limited by the issuer to the intended provider and operation. The broker caps each local execution lease at 60 seconds or the remaining issuer lifetime, whichever is shorter. Rotate a file by publishing a fresh envelope at the same path before the prior lease expires. Keep the value out of source, backups, agent mounts and application log configuration.

Existing deployments can supply `SOC_LLM_UPSTREAM_KEY` for either enabled inference scope that has no named reference. Named references take precedence for their scope. This compatibility mode constrains local use and does not shorten or revoke a static provider key. Use separate issuer-scoped leases for new deployments. The built-in model and synthetic tools work offline with no broker references.

Compose forwards reference selectors to the SOC container. For rotating file references, mount an operator-owned directory read-only into the SOC container using a deployment override.

```yaml
services:
  soc:
    environment:
      SOC_CATALOGUE_URL: https://catalogue.example/v1/item
      SOC_CATALOGUE_SECRET_REF: file:/run/soc-credentials/catalogue.json
    volumes:
      - type: bind
        source: /srv/soc/credential-leases
        target: /run/soc-credentials
        read_only: true
```

Give the SOC process (container UID 10001) read access and keep the directory outside the build context. Mount the directory so atomic file replacement is visible inside the container. Keep the mount and issuer configuration out of agent workloads.

### Vault adapter boundary

A trusted Python deployment factory can supply `CredentialBroker({"vault": VaultProvider(fetch)})` to `create_app(settings, broker=broker)` and choose a `vault:...` reference. The synchronous callback `fetch(locator, *, scope, audience)` returns `LeasedSecret(token, scope, audience, expires_at)`. Configure Vault client authentication, TLS and request timeouts in that factory. The callback maps an issuer-backed lease into an absolute UTC expiration and must not log issuer responses. The broker validates scope, audience and expiry again and exposes a generic unavailable result on failure. Vault adapter tests use an in-process synthetic provider. [Vault leases](https://developer.hashicorp.com/vault/docs/concepts/lease)

## Read-only catalogue API

Add a `tool` policy rule named `store_catalog_lookup` with the permitted SKU targets, tasks, approval requirement and cost. The registered tool appears in authenticated `GET /v1/tools?session_id=...` and the existing MCP discovery path. It uses the same HTTP tool call contract.

```json
{
  "session_id": "issued-session-id",
  "request_id": "catalogue-lookup-1",
  "name": "store_catalog_lookup",
  "arguments": {"sku": "SKU-100"}
}
```

Send it as a protected `POST /v1/tools/call`. The gateway sends an HTTPS GET with the validated SKU in the `sku` query parameter and the provider token in the Authorization header. A successful upstream response provides `sku`, `title` and integer `price_cents`. A response advertising non-identity content encoding, redirects, and results for a different SKU are rejected. The response body is capped at 32 KiB. The connector only returns those three validated fields.

Missing, expired or mismatched credentials produce `CREDENTIAL_UNAVAILABLE` before provider dispatch. The LLM API returns HTTP 503. The tool API retains its established decision/outcome envelope and records a failed outcome with that code. The prior claim, charged budget and any consumed approval retain their existing semantics. Retrying the same operation will not resolve another credential or call the provider. A read timeout records an unknown outcome, and the audit separates outcome from authorization. If a session is frozen during a slow credential fetch, the gateway rechecks the claim before dispatch. If the context changes during the request, the gateway withholds the result.

See `/docs` for the live route contracts and [agent egress templates](../deploy/README.md) to restrict direct network access.

## Upgrade, verification and recovery

Apply migration `0004` using the [SQLite migration and recovery guide](storage-migrations.md). It adds the tenant-scoped reference table. It leaves historical events and their digest inputs intact. At startup the SOC reconciles bindings with trusted host configuration and records scope changes without locator values. Back up the active WAL database, verify its journal, and confirm scoped reference restoration in an isolated directory. A restored database still needs the matching trusted host configuration and live issuer leases. To revert to the previous binary, restore the verified pre-upgrade snapshot into a separate directory.

## Limits

The SOC enforces access for traffic that reaches its gateways. It cannot stop an agent from using its own direct credentials or reaching a provider through an alternate network path. Enforce isolation in the deployed network and verify it from the agent workload. The broker checks exact issued credentials on their request and response path. It does not classify arbitrary unknown secrets or arbitrary transformations of a token. Restrict the SOC's upstream network access and keep provider destinations and plugins under trusted operator control.
