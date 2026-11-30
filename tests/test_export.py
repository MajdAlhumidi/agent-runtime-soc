import json
import xml.etree.ElementTree as ET
from pathlib import Path
from .conftest import register


def test_sanitized_ndjson_and_wazuh_sample(environment):
    client, admin, _ = environment
    a, auth = register(client, admin)
    client.post("/v1/memory/write", headers=auth, json={"session_id":a["session_id"],"request_id":"export-test","key":"demo-note","value":"synthetic export private content"}).raise_for_status()
    response = client.get("/admin/export.ndjson", headers=admin)
    assert response.status_code == 200
    records = [json.loads(line) for line in response.text.splitlines()]
    assert records and all(row["soc_product"] == "agent_runtime_soc" for row in records)
    assert a["agent_token"] not in response.text and "synthetic export private content" not in response.text
    assert all("details" not in row for row in records)
    config = Path(__file__).resolve().parents[1]/"integrations"/"wazuh"
    assert ET.parse(config/"local_rules.xml").getroot().tag == "group"
    assert json.loads((config/"sample.ndjson").read_text(encoding="utf-8"))["schema_version"] == 1
