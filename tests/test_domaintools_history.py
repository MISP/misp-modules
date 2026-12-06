import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import domaintools_history as dt

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(**config):
    return json.dumps(
        {
            "attribute": {"type": "domain", "value": "Example.ORG", "uuid": UUID},
            "config": {"api_key": "test-key", **config},
        }
    )


def response(data):
    return Mock(status_code=200, json=Mock(return_value={"response": data}))


def test_whois_snapshot_archival_date_is_independent_of_registration():
    entry = {
        "date": "2023-08-02",
        "whois": {
            "registrant": "Sample",
            "registration": {"created": "1998-08-02", "registrar": "Registrar"},
            "name_servers": ["ns.example.org."],
            "record": "Domain Name: EXAMPLE.ORG",
        },
    }
    with patch.object(dt.requests, "get", return_value=response({"history": [entry, entry]})) as get:
        result = dt.handler(query(max_results=1))["results"]
    get.assert_called_once_with(
        f"{dt.API_URL}/example.org/whois/history/",
        params={"format": "json", "limit": 1},
        headers={"X-Api-Key": "test-key", "Accept": "application/json"},
        timeout=(5, 20),
        allow_redirects=False,
    )
    obj = result["Object"][0]
    assert len(result["Object"]) == 1 and obj["name"] == "whois"
    assert obj["first_seen"] == obj["last_seen"] == "2023-08-02T00:00:00+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID


def test_hosting_changes_do_not_represent_removed_ip_as_current():
    data = {
        "domain_name": "example.org",
        "ip_history": [
            {"post_ip": "192.0.2.1", "actiondate": "2004-05-03", "action": "N"},
            {"pre_ip": "192.0.2.1", "post_ip": "", "actiondate": "2005-10-02", "action": "D"},
        ],
        "nameserver_history": [{"post_mns": "provider.example", "actiondate": "2020-01-11", "action": "T"}],
    }
    with patch.object(dt.requests, "get", return_value=response(data)):
        objects = dt.handler(query(mode="hosting"))["results"]["Object"]
    assert [obj["name"] for obj in objects] == ["domain-ip", "annotation", "annotation"]
    assert objects[0]["first_seen"] == "2004-05-03T00:00:00+00:00"
    assert objects[1]["last_seen"] == "2005-10-02T00:00:00+00:00"


def test_invalid_mode_and_error():
    with patch.object(dt.requests, "get") as get:
        assert "mode must" in dt.handler(query(mode="unsafe"))["error"]
        get.assert_not_called()
        get.side_effect = requests.Timeout("test-key")
        assert "test-key" not in dt.handler(query())["error"]


def test_legacy_username_signs_request_without_sending_the_key():
    import hmac

    with patch.object(dt.requests, "get", return_value=response({"history": []})) as get:
        assert dt.handler(query(username="fixture"))["results"]["Object"] == []
    params = get.call_args.kwargs["params"]
    assert params["api_username"] == "fixture" and "X-Api-Key" not in get.call_args.kwargs["headers"]
    message = f"fixture{params['timestamp']}/v1/example.org/whois/history/".encode()
    assert params["signature"] == hmac.new(b"test-key", message, "sha256").hexdigest()
