import base64
import hashlib
import json

from misp_modules.modules.expansion import yara_file_scan

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
SAMPLE = b"A benign YARA test sample"
RULE = 'rule example : test { strings: $text = "benign YARA test" condition: $text }'


def query(sample=SAMPLE, **fields):
    return json.dumps(
        {
            "attribute": {
                "type": "attachment",
                "value": "sample.txt",
                "uuid": UUID,
                "data": base64.b64encode(sample).decode(),
                **fields,
            }
        }
    )


def test_local_match_provides_dated_yara_object(tmp_path, monkeypatch):
    rules = tmp_path / "sample.yar"
    rules.write_text(RULE, encoding="utf-8")
    monkeypatch.setenv("MISP_YARA_RULES", str(rules))
    q = query(first_seen="2026-03-04T00:00:00Z", last_seen="2026-03-04T01:00:00Z")
    result = yara_file_scan.handler(q)
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "yara"
    assert obj["first_seen"] == "2026-03-04T00:00:00+00:00" and obj["last_seen"] == "2026-03-04T01:00:00+00:00"
    field = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert field["yara-rule-name"] == "example" and field["sha256"] == hashlib.sha256(SAMPLE).hexdigest()
    assert json.loads(field["context"]) == {"namespace": "sample.yar", "tags": ["test"]}
    assert obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert base64.b64decode(result["results"]["Attribute"][0]["data"]) == SAMPLE


def test_no_match_returns_source_and_empty_objects(tmp_path, monkeypatch):
    (tmp_path / "sample.yara").write_text(RULE, encoding="utf-8")
    monkeypatch.setenv("MISP_YARA_RULES", str(tmp_path))
    result = yara_file_scan.handler(query(b"different benign input"))
    assert result["results"]["Object"] == [] and result["results"]["Attribute"][0]["uuid"] == UUID


def test_rules_directory_must_be_configured_on_the_server(monkeypatch):
    monkeypatch.delenv("MISP_YARA_RULES", raising=False)
    assert "MISP_YARA_RULES" in yara_file_scan.handler(query())["error"]


def test_invalid_or_oversized_data_is_rejected(monkeypatch):
    assert "Invalid YARA" in yara_file_scan.handler(query(data="$$$"))["error"]
    monkeypatch.setattr(yara_file_scan, "MAX_BYTES", 4)
    assert "limit" in yara_file_scan.handler(query())["error"]
