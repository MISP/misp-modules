"""Exercise the installed FalconPy client without sending requests to Falcon."""

import json
from unittest.mock import patch

from requests import Response

SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
CONFIG = {"api_id": "test-client", "apikey": "test-secret"}
UTC = "2024-01-01T00:00:00+00:00"


def query(value="Example", kind="text", config=CONFIG, **extra):
    return json.dumps({"config": config, "attribute": dict(type=kind, value=value, uuid=SOURCE, **extra)})


def api(*rows):
    def respond(**kwargs):
        response = Response()
        response.status_code = 200
        response.headers["Content-Type"] = "application/json"
        if kwargs["url"].endswith("/oauth2/token"):
            data = {"access_token": "fake-token", "expires_in": 1800, "token_type": "bearer"}
        else:
            data = {"resources": rows, "errors": []}
        response._content = json.dumps(data).encode()
        return response

    return patch("requests.sessions.Session.request", side_effect=respond)


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def check_window(obj, first=None, last=None):
    for item in [obj, *obj["Attribute"]]:
        assert item.get("first_seen") == first
        assert item.get("last_seen") == last
    assert all(a["to_ids"] is False for a in obj["Attribute"])
