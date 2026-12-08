import gzip
import json
from unittest.mock import Mock, patch

import pytest

from misp_modules.modules.expansion import phishtank

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
URL = "https://example.org/a?b=1"
ROW = {
    "url": URL,
    "phish_id": 25,
    "in_database": True,
    "verified": "y",
    "valid": "y",
    "submitted_at": "2026-02-01T04:05:06Z",
    "verified_at": "2026-02-01T07:08:09Z",
}


def query(value=URL, **config):
    return json.dumps({"attribute": {"type": "url", "value": value, "uuid": UUID}, "config": config})


@pytest.mark.parametrize(
    ("verified", "online", "expected_status"),
    [
        (True, False, {"verified": "Yes", "online": "No"}),
        (False, True, {"verified": "No", "online": "Yes"}),
        (None, None, {}),
    ],
)
def test_api_response_returns_phishing_status_text_and_dates(verified, online, expected_status):
    row = dict(ROW, verified=verified, online=online)
    reply = Mock(status_code=200, json=Mock(return_value={"results": row}))
    with patch.object(phishtank.requests, "post", return_value=reply) as post:
        result = phishtank.handler(query(apikey="test-key"))["results"]
    assert post.call_args.kwargs["data"] == {"url": URL, "format": "json", "app_key": "test-key"}
    assert post.call_args.kwargs["allow_redirects"] is False
    obj, report = result["Object"]
    assert obj["name"] == "phishing" and report["name"] == "annotation"
    statuses = {a["object_relation"]: a for a in obj["Attribute"] if a["object_relation"] in ("verified", "online")}
    assert {relation: attr["value"] for relation, attr in statuses.items()} == expected_status
    assert all(attr["type"] == "text" for attr in statuses.values())
    details = json.loads(next(a["value"] for a in report["Attribute"] if a["object_relation"] == "text"))
    assert details["verified"] is verified
    assert details["valid"] is True
    assert obj["first_seen"] == "2026-02-01T04:05:06+00:00"
    assert obj.get("last_seen") == report.get("last_seen") == ("2026-02-01T07:08:09+00:00" if verified else None)
    assert report["ObjectReference"][0]["referenced_uuid"] == obj["uuid"]


def test_gzip_snapshot_works_without_http(tmp_path, monkeypatch):
    snapshot = tmp_path / "online-valid.json.gz"
    data = [
        {
            "url": URL,
            "submission_time": ROW["submitted_at"],
            "verification_time": ROW["verified_at"],
            "verified": "yes",
            "online": "yes",
        }
    ]
    snapshot.write_bytes(gzip.compress(json.dumps(data).encode()))
    monkeypatch.setenv("MISP_PHISHTANK_FEED", str(snapshot))
    with patch.object(phishtank.requests, "post") as post:
        assert len(phishtank.handler(query())["results"]["Object"]) == 2
        assert len(phishtank.handler(query("https://example.org/"))["results"]["Object"]) == 1
    post.assert_not_called()


def test_unconfirmed_verification_and_empty_match():
    with patch.object(phishtank, "_api", return_value=dict(ROW, valid="n")):
        obj = phishtank.handler(query())["results"]["Object"][0]
        assert "first_seen" in obj and "last_seen" not in obj
    with patch.object(phishtank, "_api", return_value=None):
        obj = phishtank.handler(query())["results"]["Object"][0]
        assert obj["name"] == "annotation" and "first_seen" not in obj and "last_seen" not in obj


def test_rejects_mismatched_response_and_invalid_url():
    reply = Mock(status_code=200, json=Mock(return_value={"results": dict(ROW, url="https://example.net/")}))
    with patch.object(phishtank.requests, "post", return_value=reply) as post:
        assert "valid HTTP" in phishtank.handler(query("file:///example"))["error"]
        post.assert_not_called()
        assert "different URL" in phishtank.handler(query())["error"]
