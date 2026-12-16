import json
from unittest.mock import patch

from requests import Response

from misp_modules.lib import symantec

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
SHA256 = "a" * 64
START = "2024-05-22T00:00:00+00:00"
END = "2024-09-24T00:00:00+00:00"


def query(kind="sha256", value=SHA256, **config):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": SOURCE},
            "config": {"region": "eu", "token": "private", **config},
        }
    )


def response(data, status=200):
    reply = Response()
    reply.status_code = status
    reply._content = json.dumps(data).encode()
    return reply


def api(*replies):
    return patch.object(
        symantec.requests, "request", side_effect=[response(r) if isinstance(r, dict) else r for r in replies]
    )


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    for item in (obj, *obj["Attribute"]):
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
