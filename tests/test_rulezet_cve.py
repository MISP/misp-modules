import json
from unittest.mock import Mock, patch
from uuid import UUID, uuid5

import pytest
import requests

from misp_modules.modules.expansion import rulezet_cve

CVE = "CVE-2026-1234"
SOURCE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
RULE_CONTENT = {
    "sigma": "title: Test example\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n",
    "suricata": 'alert tcp any any -> any any (msg:"Test example"; sid:1000001; rev:1;)\n',
    "wazuh": '<group name="test"><rule id="100001" level="3"><description>Test</description></rule></group>',
    "yara": "rule test_example { condition: false }\n",
}
TEMPLATES = {
    "annotation": "5d8dc046-15a1-4ca3-a09f-ed4ede7c4487",
    "rulezet-metadata": "5f4a076e-5e48-4534-b84d-f161de838851",
    "sigma": "aa21a3cd-ab2c-442a-9999-a5e6626591ec",
    "suricata": "3c177337-fb80-405a-a6c1-1b2ddea8684a",
    "wazuh-rule": "5150952e-4a21-4011-aa20-204b6459e657",
    "yara": "b5acf82e-ecca-4868-82fe-9dbdf4d808c3",
}


def _query(value=CVE, kind="vulnerability", uuid=SOURCE_UUID, **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": uuid, "to_ids": True}, "config": config})


def _rule(kind="sigma", rule_id=42, **fields):
    return {
        "id": rule_id,
        "uuid": str(uuid5(UUID(SOURCE_UUID), f"test-rule:{rule_id}")),
        "title": f"Test {kind}",
        "cve_id": json.dumps([CVE]),
        "format": kind,
        "to_string": RULE_CONTENT.get(kind, "Excluded format marker"),
        "author": "Test author",
        "license": "MIT",
        "source": "https://example.com/detections",
        "status": "draft",
        **fields,
    }


def _response(*rows, status=200):
    return Mock(status_code=status, **{"json.return_value": {"results": list(rows), "total_matches": len(rows)}})


def _find_object(result, name):
    (obj,) = (obj for obj in result["results"]["Object"] if obj["name"] == name)
    assert obj["template_uuid"] == TEMPLATES[name]
    assert int(obj["template_version"]) > 0
    assert all(field["to_ids"] is False for field in obj["Attribute"])
    fields = {field["object_relation"]: field["value"] for field in obj["Attribute"]}
    return obj, fields


@pytest.mark.parametrize(
    ("kind", "template", "ref"),
    [
        ("sigma", "sigma", "reference"),
        ("suricata", "suricata", "ref"),
        ("wazuh", "wazuh-rule", "reference"),
        ("yara", "yara", "reference"),
    ],
)
def test_cve_lookup_returns_templated_rules_and_metadata(kind, template, ref):
    row = _rule(kind)
    with patch.object(rulezet_cve.requests, "get", return_value=_response(row)) as get:
        result = rulezet_cve.handler(_query(f" {CVE.lower()} "))
    get.assert_called_once_with(
        "https://rulezet.org/api/rule/public/search_rules_by_cve",
        params={"cve_ids": CVE},
        timeout=(5, 25),
        allow_redirects=False,
    )
    (source,) = result["results"]["Attribute"]
    assert source["uuid"] == SOURCE_UUID
    assert source["to_ids"] is True
    rule, fields = _find_object(result, template)
    assert fields[template] == RULE_CONTENT[kind].strip()
    assert fields[ref] == "https://rulezet.org/rule/detail_rule/42"
    (rule_ref,) = rule["ObjectReference"]
    assert (rule_ref["referenced_uuid"], rule_ref["relationship_type"]) == (SOURCE_UUID, "related-to")
    metadata, fields = _find_object(result, "rulezet-metadata")
    assert fields["cve-id"] == CVE
    assert fields["uuid"] == row["uuid"]
    assert fields["format"] == kind
    assert fields["author"] == "Test author"
    assert fields["license"] == "MIT"
    assert "draft" in metadata["comment"]
    (metadata_ref,) = metadata["ObjectReference"]
    assert (metadata_ref["referenced_uuid"], metadata_ref["relationship_type"]) == (rule["uuid"], "describes")
    _, coverage = _find_object(result, "annotation")
    assert "Included 1 of those" in coverage["text"]


@pytest.mark.parametrize(
    ("created", "modified", "expected_first", "expected_last"),
    [
        ("2026-03-01 09:30", "2026-03-02 12:45", "2026-03-01T09:30:00+00:00", "2026-03-02T12:45:00+00:00"),
        ("2026-03-01T09:30:15Z", "2026-03-02T12:45:30+02:00", "2026-03-01T09:30:15+00:00", "2026-03-02T10:45:30+00:00"),
        (None, "2026-03-02 12:45", None, "2026-03-02T12:45:00+00:00"),
        ("2026-03-01 09:30", "invalid date", "2026-03-01T09:30:00+00:00", None),
        ("2026-03-01 09:30", "2026-02-28 09:30", "2026-03-01T09:30:00+00:00", None),
        ("2026-03-01", None, None, None),
    ],
)
def test_rule_observation_dates(created, modified, expected_first, expected_last):
    row = _rule(creation_date=created, last_modif=modified)
    with patch.object(rulezet_cve.requests, "get", return_value=_response(row)):
        result = rulezet_cve.handler(_query())
    rule, _ = _find_object(result, "sigma")
    (content,) = (field for field in rule["Attribute"] if field["object_relation"] == "sigma")
    for fields in (rule, content):
        for key, expected in (("first_seen", expected_first), ("last_seen", expected_last)):
            if expected is None:
                assert key not in fields
            else:
                assert fields[key] == expected
    (source,) = result["results"]["Attribute"]
    assert "first_seen" not in source and "last_seen" not in source
    _, metadata = _find_object(result, "rulezet-metadata")
    if expected_first is not None:
        assert metadata["creation-date"] == expected_first
    if expected_last is not None:
        assert metadata["last-modif"] == expected_last
    if modified == "2026-02-28 09:30":
        assert metadata["last-modif"] == "2026-02-28T09:30:00+00:00"


def test_only_exact_unique_matching_rules_are_imported_and_capped():
    rows = (
        _rule(rule_id=1),
        _rule(rule_id=2, to_string=RULE_CONTENT["sigma"].rstrip()),
        _rule(rule_id=3, cve_id=json.dumps([CVE + "0"])),
        _rule("nse", rule_id=4),
        _rule("yara", rule_id=5, is_code_format=True),
        _rule("yara", rule_id=6, cve_id=[CVE.lower()]),
        _rule("yara", rule_id=7, to_string="x" * (rulezet_cve.MAX_RULE_BYTES + 1)),
        _rule("suricata", rule_id=8),
    )
    with patch.object(rulezet_cve.requests, "get", return_value=_response(*rows)):
        result = rulezet_cve.handler(_query(max_rules="1", formats=" YARA, Sigma "))
    assert {obj["name"] for obj in result["results"]["Object"]} == {"sigma", "rulezet-metadata", "annotation"}
    _, fields = _find_object(result, "annotation")
    assert "2 unique rules" in fields["text"]
    assert "Included 1 of those (limit 1)" in fields["text"]
    assert "Excluded format marker" not in json.dumps(result)


def test_repeated_lookup_has_stable_object_attribute_and_reference_ids():
    with patch.object(rulezet_cve.requests, "get", return_value=_response(_rule())):
        first = rulezet_cve.handler(_query())
        second = rulezet_cve.handler(_query())
        other_event = rulezet_cve.handler(_query(uuid="0e9ce38c-f4eb-4178-9948-171fd879f6d5"))
    assert first == second
    assert {obj["uuid"] for obj in first["results"]["Object"]}.isdisjoint(
        obj["uuid"] for obj in other_event["results"]["Object"]
    )


def test_no_results_returns_coverage_note():
    with patch.object(rulezet_cve.requests, "get", return_value=_response()):
        result = rulezet_cve.handler(_query())
    _, fields = _find_object(result, "annotation")
    assert "Included 0 of those" in fields["text"]


@pytest.mark.parametrize(
    "query",
    [
        _query("https://example.com/" + CVE),
        _query(f"{CVE},CVE-2026-9999"),
        _query(kind="text"),
        _query(uuid="invalid"),
        _query(max_rules=51),
        _query(formats="yara,nse"),
    ],
)
def test_invalid_input_never_calls_rulezet(query):
    with patch.object(rulezet_cve.requests, "get") as get:
        assert "error" in rulezet_cve.handler(query)
    get.assert_not_called()


@pytest.mark.parametrize("status", [302, 401, 429, 503])
def test_http_errors_do_not_surface_provider_bodies(status):
    response = _response({"detail": "excluded provider body"}, status=status)
    with patch.object(rulezet_cve.requests, "get", return_value=response):
        result = rulezet_cve.handler(_query())
    assert f"HTTP {status}" in result["error"]
    response.json.assert_not_called()


def test_timeout_and_bad_response_return_errors():
    with patch.object(rulezet_cve.requests, "get", side_effect=requests.Timeout("provider request details")):
        assert rulezet_cve.handler(_query()) == {"error": "The Rulezet request failed or timed out."}
    with patch.object(rulezet_cve.requests, "get", return_value=Mock(status_code=200, **{"json.return_value": {}})):
        assert rulezet_cve.handler(_query()) == {"error": "Rulezet returned an invalid CVE search result."}
