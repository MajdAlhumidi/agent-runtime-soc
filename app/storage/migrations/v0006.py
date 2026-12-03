"""Seed the first DLP policy without rewriting legacy decisions or audit bytes."""

from ...security import canonical_json, fingerprint
from ..tenant import DEFAULT_TENANT


_V1_ACTIONS = {
    "api_key": "block",
    "bearer_credential": "block",
    "service_token": "block",
    "private_key": "block",
    "payment_card": "mask",
    "iban": "mask",
    "email": "mask",
    "phone": "mask",
}


def apply(connection):
    connection.execute("""CREATE TABLE dlp_policies (
        tenant_id TEXT NOT NULL DEFAULT 'default',
        version INTEGER NOT NULL CHECK(typeof(version) = 'integer' AND version > 0),
        actions TEXT NOT NULL CHECK(length(actions) BETWEEN 2 AND 512),
        digest TEXT NOT NULL CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
        PRIMARY KEY (tenant_id, version)
    )""")
    connection.execute("""INSERT INTO dlp_policies(tenant_id,version,actions,digest)
        VALUES(?,1,?,?)""", (DEFAULT_TENANT, canonical_json(_V1_ACTIONS), fingerprint(_V1_ACTIONS)))
    connection.execute("""ALTER TABLE decisions ADD COLUMN dlp_version INTEGER NOT NULL DEFAULT 0
        CHECK(typeof(dlp_version) = 'integer' AND dlp_version >= 0)""")
