import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

from misp_modules.lib import google_chronicle as gc

PARENT = "projects/test-project/locations/eu/instances/tenant"
BASE = "https://eu-chronicle.googleapis.com/v1/" + PARENT
ALPHA = BASE.replace("/v1/", "/v1alpha/")
START = "2025-01-01T00:00:00+00:00"
END = "2025-01-02T00:00:00+00:00"
ID = "47eb8ac7-a7b1-45b2-9d09-ec64c933b12d"
SHA = "a" * 64


def query(kind="text", value="123", **kwargs):
    config = dict(project="test-project", location="eu", instance="tenant", access_token="private")
    config.update(kwargs)
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": ID}, "config": config})


@contextmanager
def api(*replies, post=False):
    responses = [Mock(status_code=200, json=Mock(return_value=r)) if isinstance(r, dict) else r for r in replies]
    with patch.object(gc.requests, "post" if post else "get", side_effect=responses) as call:
        yield call


def fields(item):
    return {a["object_relation"]: a["value"] for a in item["Attribute"]}


def check(obj, first=None, last=None):
    assert ID in {r["referenced_uuid"] for r in obj["ObjectReference"]}
    assert obj["template_uuid"]
    for row in (obj, *obj["Attribute"]):
        assert row.get("first_seen") == first
        assert row.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
