"""Persist tenant-scoped credential references and audience bindings."""


def apply(connection):
    connection.execute("""CREATE TABLE credential_references (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        scope TEXT NOT NULL CHECK(scope IN ('llm.inference', 'llm.analyst', 'catalogue.read')),
        provider TEXT NOT NULL CHECK(provider IN ('env', 'file', 'vault', 'legacy_llm')),
        locator TEXT NOT NULL CHECK(length(locator) > 0),
        audience_digest TEXT NOT NULL CHECK(
            length(audience_digest) = 64 AND audience_digest NOT GLOB '*[^0-9a-f]*'
        ),
        PRIMARY KEY(tenant_id, scope),
        CHECK(provider != 'legacy_llm' OR (
            scope IN ('llm.inference', 'llm.analyst') AND locator = 'SOC_LLM_UPSTREAM_KEY'
        ))
    )""")
