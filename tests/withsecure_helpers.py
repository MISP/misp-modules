import json
from contextlib import contextmanager
from unittest.mock import Mock, patch

from misp_modules.lib import withsecure

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
ORG = "ec8a0100-d313-4896-b3cb-02188e060bf3"
DEVICE = "3a8f06e1-c3e8-4933-b617-e23597111644"
INCIDENT = "2c902c73-e2a6-40fd-9532-257ee102e1c1"
START = "2024-01-01T00:00:00+00:00"
END = "2024-01-02T00:00:00+00:00"


def query(kind, value, **config):
    return json.dumps(
        {
            "config": {"client_id": "client", "client_secret": "private", "organization_id": ORG, **config},
            "attribute": {"type": kind, "value": value, "uuid": SOURCE},
        }
    )


@contextmanager
def api(*pages, token=None):
    replies = [{"access_token": "test-token"} if token is None else token, *pages]
    responses = [Mock(status_code=200, json=Mock(return_value=r)) if isinstance(r, dict) else r for r in replies]
    with patch.object(withsecure.requests.Session, "request", autospec=True, side_effect=responses) as http:
        yield http


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check(obj, first=None, last=None):
    assert SOURCE in {ref["referenced_uuid"] for ref in obj["ObjectReference"]}
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
