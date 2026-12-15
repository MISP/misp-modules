import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import fdic_institution as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(value="Example Bank", kind="target-org", config=None):
    return json.dumps(
        {"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": {} if config is None else config}
    )


@pytest.fixture
def call():
    with patch.object(module.requests, "get") as call:
        call.return_value.status_code = 200
        yield call


def record(**fields):
    return {"data": {"NAME": "Example Bank", "CERT": 123, "ACTIVE": 0, "CITY": "Example", "STALP": "NY", **fields}}


def attributes(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def references(obj):
    return {(r["relationship_type"], r["referenced_uuid"]) for r in obj["ObjectReference"]}


@pytest.mark.parametrize("dated", [False, True])
def test_expansion(call, dated):
    call.return_value.json.return_value = {"data": [record(ADDRESS="10 Main St", ZIP="01234")]}
    request = json.loads(query())
    if dated:
        request["attribute"].update(first_seen="2023-01-01T04:00:00+02:00", last_seen="2023-01-05T05:30:00+01:00")
    results = module.handler(json.dumps(request))["results"]
    call.assert_called_once()
    params = call.call_args.kwargs
    assert params["timeout"] and params["allow_redirects"] is False
    assert params["params"]["filters"] == 'NAME:"Example Bank"'
    assert params["params"]["sort_by"] == "ACTIVE" and params["params"]["sort_order"] == "DESC"
    assert params["params"]["limit"] == 5
    assert set(params["params"]["fields"].split(",")) == {"NAME", "CERT", "CITY", "STALP", "ACTIVE", "ADDRESS", "ZIP"}
    assert results["Attribute"][0]["uuid"] == UUID
    summary, bank = results["Object"]
    for obj in (summary, bank):
        if dated:
            assert obj["first_seen"] == "2023-01-01T02:00:00+00:00"
            assert obj["last_seen"] == "2023-01-05T04:30:00+00:00"
        else:
            assert "first_seen" not in obj and "last_seen" not in obj
        assert all(a["to_ids"] is False for a in obj["Attribute"])

    assert summary["name"] == "annotation"
    assert "Example Bank | FDIC 123 | Example, NY | inactive" in attributes(summary)["text"]
    assert references(summary) == {("describes", UUID), ("annotates", bank["uuid"])}
    assert references(bank) == {("related-to", UUID)}
    assert bank["name"] == "ftm-Organization"
    assert attributes(bank) == {
        "name": "Example Bank",
        "idNumber": "FDIC 123",
        "address": "10 Main St, Example, NY 01234",
        "status": "inactive",
        "publisher": "FDIC BankFind",
        "sourceUrl": "https://banks.data.fdic.gov/bankfind-suite/bankfind/details/123",
    }


def test_same_name_keeps_candidates_separate(call):
    call.return_value.json.return_value = {
        "data": [record(CERT="456", ACTIVE=1, CITY="Albany"), record(ADDRESS=None, ZIP=None)]
    }
    request = json.loads(query(kind="whois-registrant-org"))
    request["attribute"]["last_seen"] = "2024-01-01T00:00:00Z"
    summary, active, inactive = module.handler(json.dumps(request))["results"]["Object"]
    assert active["uuid"] != inactive["uuid"]
    assert references(summary) == {("describes", UUID), ("annotates", active["uuid"]), ("annotates", inactive["uuid"])}
    assert references(active) == references(inactive) == {("related-to", UUID)}
    assert attributes(active)["idNumber"] == "FDIC 456"
    assert attributes(active)["status"] == "active"
    assert attributes(active)["address"] == "Albany, NY"
    assert attributes(inactive)["idNumber"] == "FDIC 123"
    assert attributes(inactive)["address"] == "Example, NY"
    for obj in (summary, active, inactive):
        assert obj["last_seen"] == "2024-01-01T00:00:00+00:00"
        assert "first_seen" not in obj


def test_five_candidate_limit_and_summary_count(call):
    call.return_value.json.return_value = {"data": [record(CERT=i) for i in range(1, 7)], "meta": {"total": 81}}
    summary, *banks = module.handler(query())["results"]["Object"]
    assert len(banks) == 5
    assert "Showing 5 of 81 matches." in attributes(summary)["text"]
    assert "FDIC 6" not in attributes(summary)["text"]
    assert references(summary) == {("describes", UUID)} | {("annotates", bank["uuid"]) for bank in banks}


@pytest.mark.parametrize("invalid", [record(CERT="1/2"), record(ACTIVE=True), record(CITY=" "), {"data": {}}])
def test_invalid_candidate_does_not_return_partial_results(call, invalid):
    call.return_value.json.return_value = {"data": [record(), invalid]}
    result = module.handler(query())
    assert "error" in result and "results" not in result


def test_rejects_bad_input_locally(call):
    assert module.handler() is False
    assert "error" in module.handler("{}")
    assert "error" in module.handler(query(kind="md5"))
    assert "error" in module.handler(query(value='Example" OR *'))
    call.assert_not_called()


def test_handles_invalid_response_http_errors_and_timeouts(call):
    call.return_value.json.return_value = []
    assert "error" in module.handler(query())
    call.return_value.status_code = 429
    assert "429" in module.handler(query())["error"]
    call.side_effect = requests.Timeout("test-secret")
    assert "test-secret" not in module.handler(query())["error"]


def test_no_match_preserves_source(call):
    call.return_value.json.return_value = {"data": []}
    request = json.loads(query())
    request["attribute"]["first_seen"] = "2024-01-01T00:00:00Z"
    result = module.handler(json.dumps(request))["results"]
    (obj,) = result["Object"]
    assert obj["first_seen"] == "2024-01-01T00:00:00+00:00" and "last_seen" not in obj
    assert references(obj) == {("describes", UUID)}
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == result["Attribute"][0]["uuid"] == UUID
    assert obj["Attribute"][0]["value"] == "FDIC returned no matching institution."
    assert obj["Attribute"][0]["to_ids"] is False
