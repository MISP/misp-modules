import base64
import json

import pytest

from misp_modules.modules.import_mod import cortex_job_import as cortex

REPORT = {
    "success": True,
    "summary": {"taxonomies": [{"level": "info", "namespace": "Example"}]},
    "full": {"sample": ["details"]},
    "artifacts": [
        {"dataType": "domain", "data": "example.org", "tlp": 2, "tags": ["test"], "first_seen": 1700000000},
        {"dataType": "hash", "data": "A" * 64, "last_seen": 1700000010},
        {"dataType": "file", "attachment": {"name": "sample.pdf", "size": 20, "contentType": "application/pdf"}},
        {"dataType": "url", "data": "http://example.org"},
        {"dataType": "mail", "data": "name@example.org"},
        {"dataType": "ip", "data": "invalid"},
        {"dataType": "other", "data": "not imported"},
    ],
    "operations": [{"type": "some-operation"}],
}


def query(payload, **config):
    return json.dumps({"data": base64.b64encode(json.dumps(payload).encode()).decode(), "config": config})


def value(obj, relation):
    return next(a["value"] for a in obj["Attribute"] if a["object_relation"] == relation)


def test_job_envelope_maps_dates_artifacts_and_references():
    payload = {
        "_id": "job-01",
        "workerName": "Example",
        "status": "Success",
        "dataType": "ip",
        "data": "192.0.2.1",
        "startDate": 1700000000000,
        "endDate": 1700000001000,
        "report": REPORT,
        "parameters": {"apikey": "private"},
    }
    objects = cortex.handler(query(payload))["results"]["Object"]
    assert [o["name"] for o in objects] == ["annotation", "ip-port", "domain-ip", "file", "file", "url", "user-account"]
    source, target, domain, hash_file, attachment, url, mail = objects
    report_text = value(source, "text")
    context = json.loads(report_text)
    assert context["job"]["startDate"] == "2023-11-14T22:13:20+00:00"
    assert context["job"]["endDate"] == "2023-11-14T22:13:21+00:00"
    assert context["artifacts_imported"] == 5 and context["artifacts_skipped"] == 2
    assert context["summary"] == REPORT["summary"]
    assert "private" not in report_text and "some-operation" not in report_text
    assert all(o["ObjectReference"][0]["referenced_uuid"] == source["uuid"] for o in objects[1:])
    assert target["ObjectReference"][0]["relationship_type"] == "analyzed-by"
    assert domain["ObjectReference"][0]["relationship_type"] == "extracted-from"
    assert domain["first_seen"] == "2023-11-14T22:13:20+00:00" and "last_seen" not in domain
    assert hash_file["last_seen"] == "2023-11-14T22:13:30+00:00" and "first_seen" not in hash_file
    assert "last_seen" not in target and "first_seen" not in source
    assert value(hash_file, "sha256") == "a" * 64
    assert value(attachment, "filename") == "sample.pdf"
    assert value(url, "url") == "http://example.org"
    assert value(mail, "email") == "name@example.org"
    assert all(not a["to_ids"] for o in objects for a in o["Attribute"])


@pytest.mark.parametrize("full", [REPORT["full"], [], ["details"], "details", 0, False, None])
def test_bare_report_with_optional_full_details(full):
    report = dict(REPORT, full=full)
    default, *artifacts = cortex.handler(query(report))["results"]["Object"]
    assert all(a["object_relation"] != "attachment" for a in default["Attribute"])
    assert len(artifacts) == 5
    assert json.loads(value(default, "text"))["summary"] == REPORT["summary"]
    source = cortex.handler(query(report, include_full=True))["results"]["Object"][0]
    attachment = next(a for a in source["Attribute"] if a["object_relation"] == "attachment")
    assert attachment["value"] == "cortex-worker-details.json"
    attached = json.loads(base64.b64decode(attachment["data"]))
    assert type(attached) is type(full) and attached == full


def test_rejects_failed_unfinished_and_unrelated_reports():
    for payload in (
        {"report": "Running"},
        {"report": {"success": False}},
        {"success": True},
        {"success": True, "full": [], "summary": []},
        {"success": True, "full": [], "artifacts": {}},
        [],
        {},
    ):
        assert "error" in cortex.handler(query(payload))
    assert "error" in cortex.handler(json.dumps({"data": "%invalid%"}))


def test_file_and_artifact_caps(monkeypatch):
    monkeypatch.setattr(cortex, "MAX_ARTIFACTS", 0)
    assert "artifacts" in cortex.handler(query(REPORT))["error"]
    monkeypatch.setattr(cortex, "MAX_REPORT", 2)
    assert "5 MiB" in cortex.handler(query(REPORT))["error"]
