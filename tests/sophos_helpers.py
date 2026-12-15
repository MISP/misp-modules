import json
from unittest.mock import Mock, patch

from misp_modules.lib import sophos

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
TENANT = "5c99edf5-5801-43c7-8342-4599c6cf7c34"
REGION = "https://api-eu01.central.sophos.com"
CONFIG = {"client_id": "client", "client_secret": "private"}
WHO = {"idType": "tenant", "id": TENANT, "apiHosts": {"dataRegion": REGION}}
TIME = "2026-02-01T04:05:06Z"
UTC = "2026-02-01T04:05:06+00:00"


def query(kind="uuid", value=SOURCE, **extra):
    return json.dumps({"config": CONFIG, "attribute": dict(type=kind, value=value, uuid=SOURCE, **extra)})


def response(data, status=200):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    return reply


def api(*pages):
    replies = [response({"access_token": "token"}), response(WHO), *(response(p) for p in pages)]
    return patch.object(sophos.requests, "request", side_effect=replies)


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check_window(obj, first=UTC, last=UTC):
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
