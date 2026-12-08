import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.action_mod import eclecticiq_indicator_publish as publish

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ENTITY = "5078d480-7a7e-4b6a-9f22-77656e72bb3b"
ENDPOINT = "https://cti.example.org"
ATTRIBUTE = {
    "uuid": UUID,
    "type": "domain",
    "value": "Example.ORG",
    "to_ids": True,
    "first_seen": "2023-08-01T04:05:06Z",
    "last_seen": "2023-09-01T10:11:12Z",
}


def query(attrs=None, **options):
    return json.dumps(
        {
            "data": {
                "Event": {
                    "uuid": UUID,
                    "Tag": [{"name": "tlp:amber+strict"}],
                    "Attribute": [ATTRIBUTE] if attrs is None else attrs,
                }
            },
            "params": {"source_id": UUID, **options},
        }
    )


def settings(monkeypatch):
    monkeypatch.setenv("MISP_ECLECTICIQ_URL", ENDPOINT)
    monkeypatch.setenv("MISP_ECLECTICIQ_TOKEN", "test-token")


def test_preview_is_stable_and_preserves_dates_and_tlp():
    with patch.object(publish.requests, "put") as put:
        result = publish.handler(query())["data"]
        again = publish.handler(query())["data"]
    put.assert_not_called()
    (entry,) = result["payload"]["data"]
    assert entry == again["payload"]["data"][0]
    assert entry["observables"] == [{"type": "domain", "value": "example.org"}]
    assert entry["meta"]["tlp_color"] == "AMBER_STRICT"
    assert entry["meta"]["estimated_observed_time"] == "2023-09-01T10:11:12+00:00"


@pytest.mark.parametrize(
    ("event_tags", "envelope_tags"),
    [
        ({"Tag": [{"name": "tlp:green"}]}, {"EventTag": [{"Tag": {"name": "tlp:amber+strict"}}]}),
        ({"EventTag": [{"Tag": {"name": "tlp:amber+strict"}}]}, {"EventTag": [{"Tag": {"name": "tlp:green"}}]}),
        ({"Tag": [{"name": "tlp:green"}]}, {"Tag": [{"name": "tlp:amber+strict"}]}),
    ],
)
def test_preview_preserves_most_restrictive_legacy_and_direct_tags(event_tags, envelope_tags):
    data = {
        "Event": {"uuid": UUID, **event_tags},
        "Attribute": [
            dict(ATTRIBUTE, Tag=[{"name": "tlp:clear"}], AttributeTag=[{"Tag": {"name": "TLP:RED"}}]),
            dict(ATTRIBUTE, uuid=ENTITY, value="another.example.org"),
        ],
        **envelope_tags,
    }
    with patch.object(publish.requests, "put") as put:
        result = publish.handler(json.dumps({"data": data, "params": {"source_id": UUID}}))["data"]
    put.assert_not_called()
    assert [entry["meta"]["tlp_color"] for entry in result["payload"]["data"]] == ["RED", "AMBER_STRICT"]


def test_confirmed_publish_returns_dated_linked_annotation(monkeypatch):
    settings(monkeypatch)
    ext = f"{{https://www.misp-project.org}}indicator-{UUID}"
    reply = Mock(status_code=200, json=Mock(return_value={"data": [{"id": ENTITY, "data": {"id": ext}}]}))
    with patch.object(publish.requests, "put", return_value=reply) as put:
        result = publish.handler(query(dry_run=False))["data"]
    put.assert_called_once()
    assert put.call_args.args[0] == f"{ENDPOINT}/api/v2/entities"
    assert put.call_args.kwargs["allow_redirects"] is False
    assert result["entity_ids"] == [ENTITY]
    obj = result["Object"][0]
    assert obj["first_seen"] == "2023-08-01T04:05:06+00:00" and obj["last_seen"] == "2023-09-01T10:11:12+00:00"
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID


def test_empty_event_and_invalid_source_do_not_attempt_network(monkeypatch):
    settings(monkeypatch)
    with patch.object(publish.requests, "put") as put:
        assert publish.handler(query([dict(ATTRIBUTE, to_ids=False)], dry_run=False))["data"]["indicator_count"] == 0
        assert "source UUID" in publish.handler(query(source_id="invalid", dry_run=False))["error"]
    put.assert_not_called()


def test_partial_or_failed_response_is_reported_without_secrets(monkeypatch):
    settings(monkeypatch)
    with patch.object(publish.requests, "put") as put:
        put.return_value = Mock(status_code=200, json=Mock(return_value={"data": []}))
        assert "different set" in publish.handler(query(dry_run=False))["error"]
        put.side_effect = requests.Timeout("test-token")
        assert "test-token" not in publish.handler(query(dry_run=False))["error"]
