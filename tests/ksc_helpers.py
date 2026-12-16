import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

from misp_modules.lib import ksc

ORIGIN = "https://ksc.example.org:13299"
SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
TIME = "2024-01-01T00:00:00Z"
UTC = "2024-01-01T00:00:00+00:00"
END = "2024-01-02T00:00:00+00:00"
MD5 = "a" * 32
SHA256 = "b" * 64


def query(kind, value, **extra):
    return json.dumps({"config": {"token": "private"}, "attribute": dict(type=kind, value=value, uuid=SOURCE, **extra)})


def typed(kind, value):
    return {"type": kind, "value": value}


def records(rows):
    return {"KLCSP_ITERATOR_ARRAY": [typed("params", row) for row in rows]}


@contextmanager
def api(*responses):
    replies = [{"PxgRetVal": "session"}, *responses, {}]
    replies = [Mock(status_code=200, json=Mock(return_value=r)) if isinstance(r, dict) else r for r in replies]
    with (
        patch.dict("os.environ", MISP_KSC_URL=ORIGIN),
        patch.object(ksc.requests.Session, "post", side_effect=replies) as post,
    ):
        yield post


def view(*rows):
    pages = [{"pRecords": records(rows)}] if rows else []
    return api({"wstrIteratorId": "iterator"}, {"PxgRetVal": len(rows)}, *pages, {})


def group(*rows):
    pages = [{"pChunk": records(rows), "PxgRetVal": len(rows)}] if rows else []
    return api({"strAccessor": "accessor", "PxgRetVal": len(rows)}, *pages, {})


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
