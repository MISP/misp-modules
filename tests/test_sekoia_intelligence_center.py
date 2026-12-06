import json
from unittest.mock import Mock, patch

import requests

from misp_modules.modules.expansion import sekoia_intelligence_center as sekoia

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="hostname", value="Example.Org.", **config):
    return json.dumps(
        {
            "attribute": {"type": kind, "value": value, "uuid": UUID},
            "config": {"api_key": "test-key", **config},
        }
    )


def response(body, code=200):
    return Mock(status_code=code, json=Mock(return_value=body))


def test_context_bundle_keeps_observed_bounds_separate_from_indicator_validity():
    indicator = {"type": "indicator", "valid_from": "2026-03-01T04:00:00Z"}
    observed = {
        "type": "observed-data",
        "first_observed": "2026-02-26T04:00:00Z",
        "last_observed": "2026-03-05T05:30:00Z",
    }
    with patch.object(
        sekoia.requests, "get", return_value=response({"items": [{"type": "bundle", "objects": [indicator, observed]}]})
    ) as get:
        indicator_note, observed_note = sekoia.handler(query())["results"]["Object"]
    get.assert_called_once_with(
        f"{sekoia.API_URL}/indicators/context",
        params={"type": "domain-name", "value": "example.org"},
        headers={"Authorization": "Bearer test-key", "Accept": "application/json"},
        timeout=(5, 15),
        allow_redirects=False,
    )
    assert "first_seen" not in indicator_note
    assert observed_note["first_seen"] == "2026-02-26T04:00:00+00:00"
    assert observed_note["last_seen"] == "2026-03-05T05:30:00+00:00"
    assert observed_note["ObjectReference"][0]["referenced_uuid"] == UUID


def test_observable_search_verifies_hash_locally():
    digest = "a" * 64
    rows = [
        {"type": "file", "hashes": {"SHA-256": "b" * 64}},
        {"type": "file", "hashes": {"SHA-256": digest.upper()}, "x_ic_indicated_threats": ["example"]},
    ]
    with patch.object(sekoia.requests, "post", return_value=response({"items": rows})) as post:
        (obj,) = sekoia.handler(query("sha256", digest, mode="observables", max_results=1))["results"]["Object"]
    assert obj["name"] == "annotation"
    assert post.call_args.kwargs["json"] == {"term": digest}
    assert post.call_args.kwargs["params"] == {"with_indicated_threats": "1"}


def test_indicators_uses_typed_ipv6_and_preserves_no_match():
    with patch.object(sekoia.requests, "get", return_value=response({"items": []})) as get:
        result = sekoia.handler(query("ip-dst", "2001:0db8::1", mode="indicators"))["results"]
    assert get.call_args.args[0] == f"{sekoia.API_URL}/indicators"
    assert get.call_args.kwargs["params"] == {"type": "ipv6-addr", "value": "2001:db8::1"}
    assert result["Object"] == [] and result["Attribute"][0]["uuid"] == UUID


def test_errors_and_inputs_do_not_leak_the_key():
    with patch.object(sekoia.requests, "get") as get:
        assert "Invalid SHA256" in sekoia.handler(query("sha256", "bad"))["error"]
        get.assert_not_called()
        get.return_value = response({}, 403)
        assert "HTTP 403" in sekoia.handler(query())["error"]
        get.side_effect = requests.Timeout("test-key")
        assert "test-key" not in sekoia.handler(query())["error"]
