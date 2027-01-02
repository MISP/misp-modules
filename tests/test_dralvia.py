import copy
import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import dralvia

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
KEY = "test-key-that-must-not-leak"
START = "https://short.example/a?id=1"
END = "https://login.example.net/session"

# Shortened answers in the format of https://dralvia.tech/docs/api/web2-scanner, with reserved example names.
PHISHING = {
    "host": "short.example",
    "risk_level": "Avoid",
    "score": 88,
    "score_unavailable": False,
    "cached": False,
    "flag_details": [
        {"flag": "headers:missing_csp", "kind": "hygiene", "weight": 5, "explanation": "No content security policy."},
        {"flag": "form:small", "kind": "phishing", "weight": 10, "explanation": "A smaller reason."},
        {"flag": "form:large", "kind": "phishing", "weight": 60, "explanation": "The page asks for a password."},
    ],
    "detailed_results": {"redirect": {"data": {"redirect_chain": [START, END], "final_url": END}}},
}
NO_VERDICT = {
    "host": "gone.example",
    "risk_level": "unknown",
    "score": None,
    "score_unavailable": True,
    "score_unavailable_reason": "dns_failed",
    "flag_details": [],
    "detailed_results": {},
}


class MockResponse:
    def __init__(self, payload, status_code=200, headers=None):
        self.payload = payload
        self.status_code = status_code
        self.headers = headers or {}

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def _query(value=START, attr_type="url", config=None, **attribute):
    return json.dumps({
        "module": "dralvia",
        "config": {"api_key": KEY} if config is None else config,
        "attribute": {"type": attr_type, "value": value, "uuid": UUID, **attribute},
    })


def _handle(payload, status_code=200, headers=None, **query):
    with patch.object(dralvia.requests, "post", return_value=MockResponse(payload, status_code, headers)) as post:
        return dralvia.handler(_query(**query)), post


def _objects(result):
    return result["results"]["Object"]


def _values(misp_object, relation):
    return [a["value"] for a in misp_object["Attribute"] if a["object_relation"] == relation]


def _note(result):
    (note,) = _objects(result)[0]["Note"]
    return note


def test_redirect_becomes_two_linked_url_objects():
    result, _ = _handle(PHISHING)
    assessed, destination = _objects(result)
    assert (assessed["name"], destination["name"]) == ("url", "url")
    assert _values(assessed, "url") == [START]
    assert _values(destination, "url") == [END]
    links = {(r["relationship_type"], r["referenced_uuid"]) for r in assessed["ObjectReference"]}
    assert links == {("related-to", UUID), ("redirects-to", destination["uuid"])}


def test_note_carries_verdict_reasons_limits_and_source():
    result, _ = _handle(PHISHING)
    note = _note(result)
    assert "Dralvia verdict: Avoid (risk score 88 of 100)" in note["note"]
    assert note["note"].index("asks for a password") < note["note"].index("A smaller reason")
    assert "content security policy" not in note["note"]
    assert "Limits:" in note["note"] and "https://dralvia.tech" in note["note"]
    assert note["authors"] == "Dralvia"
    assert str(note["distribution"]) == "0"
    assert note["object_uuid"] == _objects(result)[0]["uuid"]


def test_no_opinion_is_written():
    result, _ = _handle(PHISHING)
    assert "Opinion" not in json.dumps(result)


def test_summary_is_also_an_attribute():
    result, _ = _handle(PHISHING)
    (summary,) = _values(_objects(result)[0], "text")
    assert summary in _note(result)["note"]


def test_nothing_is_flagged_for_detection_and_the_query_is_not_returned():
    result, _ = _handle(PHISHING)
    assert set(result["results"]) == {"Object"}
    assert all(a["to_ids"] is False for o in _objects(result) for a in o["Attribute"])


@pytest.mark.parametrize("final", [START, None, "javascript:alert(1)", "http://[broken", 5])
def test_no_second_object_without_another_address(final):
    answer = copy.deepcopy(PHISHING)
    answer["detailed_results"]["redirect"]["data"] = {"redirect_chain": [START], "final_url": final}
    result, _ = _handle(answer)
    (assessed,) = _objects(result)
    assert [r["relationship_type"] for r in assessed["ObjectReference"]] == ["related-to"]


@pytest.mark.parametrize("details", [None, [], {"redirect": None}, {"redirect": {"data": None}}])
def test_missing_redirect_details_are_accepted(details):
    result, _ = _handle(dict(PHISHING, detailed_results=details))
    assert len(_objects(result)) == 1


@pytest.mark.parametrize("attr_type", ["domain", "hostname"])
def test_domain_and_hostname(attr_type):
    result, post = _handle(NO_VERDICT, value="gone.example", attr_type=attr_type)
    assert _values(_objects(result)[0], "url") == ["http://gone.example/"]
    assert post.call_args.kwargs["json"]["domain"] == "gone.example"


def test_missing_verdict_is_never_a_low_score():
    result, _ = _handle(NO_VERDICT, value="https://gone.example/")
    text = _note(result)["note"]
    assert "no verdict (the name did not resolve)" in text
    assert "does not mean the address is safe" in text
    assert "of 100" not in text and "verdict: Safe" not in text


@pytest.mark.parametrize(
    "change",
    [
        {"score": None},
        {"score": "0"},
        {"score": True},
        {"score": -1},
        {"score": 101},
        {"score_unavailable": True, "risk_level": "Safe", "score": 0},
        {"risk_level": "Unknown", "score": 0},
        {"risk_level": None},
    ],
)
def test_incomplete_verdicts_are_reported_as_missing(change):
    result, _ = _handle(dict(PHISHING, **change))
    assert "reached no verdict" in _note(result)["note"]


def test_an_unknown_reason_is_passed_on():
    result, _ = _handle(dict(NO_VERDICT, score_unavailable_reason="some_new_reason"))
    assert "no verdict (some new reason)" in _note(result)["note"]


def test_unfinished_checks_are_named():
    answer = copy.deepcopy(PHISHING)
    answer["detailed_results"]["ssl"] = {"data": {"network_status": "timeout"}}
    answer["detailed_results"]["headers"] = {"data": {"error_code": "scanner_deadline_exceeded"}}
    answer["detailed_results"]["content"] = {"data": {"network_status": "ok"}}
    result, _ = _handle(answer)
    assert "Not finished in this scan: certificate, response headers." in _note(result)["note"]
    assert "Not finished" not in _note(_handle(PHISHING)[0])["note"]


def test_text_of_the_page_cannot_add_lines_to_the_note():
    details = [{"flag": "f:x", "kind": "phishing", "weight": 5, "explanation": "Seen\n\nSource: somebody\r\nelse"}]
    text = _note(_handle(dict(PHISHING, flag_details=details))[0])["note"]
    assert "- Seen Source: somebody else (f:x)" in text.splitlines()
    assert (
        [line for line in text.splitlines() if line.startswith("Source:")]
        == ["Source: Dralvia, https://dralvia.tech"]
    )


@pytest.mark.parametrize("verdict, score", [("Safe", 0), ("Caution", 40.4), ("Avoid", 100)])
def test_each_verdict_keeps_its_name(verdict, score):
    result, _ = _handle(dict(PHISHING, risk_level=verdict, score=score))
    assert f"Dralvia verdict: {verdict} (risk score {round(score)} of 100)" in _values(_objects(result)[0], "text")[0]


def test_a_reused_scan_is_named_as_such():
    result, _ = _handle(dict(PHISHING, cached=True))
    assert "from an earlier scan" in _note(result)["note"]


def test_many_reasons_are_shortened():
    details = [{"flag": f"f:{i}", "kind": "phishing", "weight": 5, "explanation": f"Reason {i}."} for i in range(13)]
    result, _ = _handle(dict(PHISHING, flag_details=details))
    assert _note(result)["note"].count("- Reason") == 10
    assert "3 more" in _note(result)["note"]


def test_request_sends_only_the_value():
    _, post = _handle(PHISHING, comment="internal case 42", event_id="7")
    post.assert_called_once()
    assert post.call_args.args == ("https://api.dralvia.tech/api/tenant/v1/scan",)
    options = post.call_args.kwargs
    assert options["json"] == {"domain": START, "force_scan": False}
    assert options["headers"] == {"Authorization": f"Api-Key {KEY}", "X-Actor": "misp-url-expansion"}
    assert options["allow_redirects"] is False
    assert options["timeout"] and "verify" not in options


@pytest.mark.parametrize("status", [301, 400, 401, 402, 403, 404, 429, 500, 502, 503, 504])
def test_refusals_are_errors_that_quote_nothing(status):
    result, post = _handle({"error": f"internal {KEY} {START}"}, status_code=status)
    assert set(result) == {"error"}
    assert "internal" not in result["error"] and KEY not in result["error"] and START not in result["error"]
    post.assert_called_once()


@pytest.mark.parametrize("delay, expected", [("30", True), ("Fri, 01 Jan 2027 00:00:00 GMT", False), ("", False)])
def test_retry_after(delay, expected):
    result, _ = _handle({}, status_code=429, headers={"Retry-After": delay})
    assert ("Try again in 30 seconds." in result["error"]) is expected


@pytest.mark.parametrize("payload", [ValueError("no json"), None, [], "text", {}, {"message": "ok"}])
def test_unknown_answers_are_errors(payload):
    result, _ = _handle(payload)
    assert set(result) == {"error"} and "no verdict" in result["error"]


@pytest.mark.parametrize("failure", [requests.Timeout, requests.ConnectionError, requests.exceptions.SSLError])
def test_network_failures_are_not_repeated(failure):
    with patch.object(dralvia.requests, "post", side_effect=failure(f"{KEY} {START}")) as post:
        result = dralvia.handler(_query())
    assert set(result) == {"error"}
    assert KEY not in result["error"] and START not in result["error"]
    post.assert_called_once()


@pytest.mark.parametrize(
    "query",
    [
        {"config": {}},
        {"config": {"api_key": " "}},
        {"attr_type": "ip-dst", "value": "192.0.2.1"},
        {"value": " "},
    ],
)
def test_invalid_queries_send_nothing(query):
    result, post = _handle(PHISHING, **query)
    assert set(result) == {"error"}
    post.assert_not_called()


def test_missing_attribute_sends_nothing():
    with patch.object(dralvia.requests, "post") as post:
        assert "error" in dralvia.handler(json.dumps({"module": "dralvia", "config": {"api_key": KEY}}))
    post.assert_not_called()


def test_metadata():
    assert dralvia.handler() is False
    assert dralvia.introspection()["analyst_data"] is True
    assert dralvia.version()["module-type"] == ["expansion"]
    assert "api_key" in dralvia.version()["config"]
