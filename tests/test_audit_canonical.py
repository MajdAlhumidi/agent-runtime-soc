"""Permanent canonical version 1 byte and digest compatibility fixtures."""
import json
from pathlib import Path

import pytest

from app.audit import canonical_bytes_v1, digest_event


GOLDEN_V1 = Path(__file__).with_name("fixtures") / "audit-canonical-v1.json"


@pytest.mark.parametrize("index", [0, 1])
def test_frozen_canonical_v1_bytes_and_sha256(index):
    fixture = json.loads(GOLDEN_V1.read_text(encoding="utf-8"))
    sample = fixture["records"][index]
    previous = sample["previous_digest"]
    row = dict(reversed(tuple(sample["row"].items())))
    row["future_metadata"] = "outside the version 1 record field set"
    if index:
        assert previous == fixture["records"][index - 1]["digest"]

    assert canonical_bytes_v1(row, previous, fixture["chain_id"]) == sample["canonical"].encode("utf-8")
    assert digest_event(row, previous, canonical_version=fixture["canonical_version"],
                        chain_id=fixture["chain_id"]) == sample["digest"]
