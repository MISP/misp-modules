import json
from unittest.mock import Mock, patch

from misp_modules.lib import eset_connect

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
ID = "7b2d080a-2dff-493d-9e09-70f7a930be1f"
CONFIG = {"region": "EU", "username": "user", "password": "private"}
TIME = "2024-01-01T00:00:00Z"
UTC = "2024-01-01T00:00:00+00:00"
END = "2024-01-02T00:00:00+00:00"


def query(kind="uuid", value=ID, **extra):
    return json.dumps({"config": CONFIG, "attribute": dict(type=kind, value=value, uuid=SOURCE, **extra)})


def response(data, status=200):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    return reply


def api(*pages):
    replies = [response({"access_token": "token"}), *(response(p) for p in pages)]
    return patch.object(eset_connect.requests, "request", side_effect=replies)


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
