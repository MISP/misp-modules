import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

from misp_modules.lib import trend_vision_one as v1

BASE = "https://api.eu.xdr.trendmicro.com"
SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
ID = "7f6fb032-7c32-4410-be1a-17889407d29f"
START = "2024-01-01T00:00:00+00:00"
END = "2024-01-02T00:00:00+00:00"
SHA1 = "a" * 40
SHA256 = "b" * 64


def query(kind="uuid", value=ID, token="private"):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": SOURCE}, "config": {"token": token}})


@contextmanager
def api(*responses, base=BASE):
    replies = [Mock(status_code=200, json=Mock(return_value=r)) if isinstance(r, dict) else r for r in responses]
    with patch.dict("os.environ", TMV1_URL=base), patch.object(v1.requests, "get", side_effect=replies) as get:
        yield get


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    assert obj["template_uuid"]
    for item in (obj, *obj["Attribute"]):
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
