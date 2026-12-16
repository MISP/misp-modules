import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

from misp_modules.lib import gravityzone as gz

BASE = "https://gz.example.org/api"
SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
ID = "a" * 24
OTHER = "b" * 24
SHA256 = "c" * 64
START = "2026-03-15T13:00:00+00:00"
END = "2026-03-16T13:00:00+00:00"


def query(kind="text", value=ID, **config):
    return json.dumps(
        {"config": config or {"apikey": "private"}, "attribute": {"type": kind, "value": value, "uuid": SOURCE}}
    )


def page(*items, number=1, total=None, **extra):
    return dict(items=list(items), page=number, total=len(items) if total is None else total, **extra)


@contextmanager
def api(*results, base=BASE):
    responses = iter(results)

    def post(url, json, **kwargs):
        result = next(responses)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, Mock):
            return result
        body = {"id": json["id"], "jsonrpc": "2.0", "result": result}
        return Mock(status_code=200, json=Mock(return_value=body))

    with (
        patch.dict("os.environ", MISP_GRAVITYZONE_URL=base),
        patch.object(gz.requests, "post", side_effect=post) as mock,
    ):
        yield mock


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    assert obj["template_uuid"]
    for item in (obj, *obj["Attribute"]):
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
