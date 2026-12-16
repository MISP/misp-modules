import json
from unittest.mock import Mock, patch

from misp_modules.lib import microsoft_graph as graph

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
TIME = "2024-01-01T01:00:00+01:00"
UTC = "2024-01-01T00:00:00+00:00"
END = "2024-01-03T00:00:00+00:00"


def query(value="abc", kind="text", **config):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": SOURCE, "comment": "original"},
            "config": {"token": "test-key", **config},
        }
    )


def api(*pages):
    replies = [Mock(status_code=200, json=Mock(return_value=page)) for page in pages]
    return patch.object(graph.requests, "request", side_effect=replies)


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check_window(obj, first=None, last=None):
    assert obj["template_uuid"]
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
