import json
from uuid import UUID

import pytest

from misp_modules.modules.expansion import loldrivers_hash as module

SOURCE = str(UUID(int=1))
RECORD = str(UUID(int=2))
SHA256 = "ab" * 32
OTHER = "ef" * 32


def lookup(digest=SHA256):
    return module.handler(json.dumps({"attribute": {"type": "sha256", "value": digest, "uuid": SOURCE}}))


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    record = {
        "Id": RECORD,
        "Category": "vulnerable driver",
        "Tags": ["example.sys"],
        "KnownVulnerableSamples": [
            {"SHA256": SHA256.upper(), "ResearchEvidence": {"OriginalFilename": "first.sys"}},
            {"SHA256": SHA256, "Filename": "first.sys"},
            {"SHA256": "cd" * 32, "Filename": "second.sys", "Authentihash": {"SHA256": OTHER}},
            {"SHA1": "a" * 40},
        ],
    }
    path = tmp_path / "drivers.json"
    path.write_text(json.dumps([record]))
    monkeypatch.setenv("LOLDRIVERS_CATALOG_PATH", str(path))
    return path


def test_exact_match(catalog):
    (obj,) = lookup(SHA256.upper())["results"]["Object"]
    assert obj["name"] == "annotation"
    assert obj["ObjectReference"][0]["referenced_uuid"] == SOURCE
    attrs = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert attrs["ref"] == f"https://www.loldrivers.io/drivers/{RECORD}/"
    assert json.loads(attrs["text"]) == {
        "sha256": SHA256,
        "classification": "vulnerable driver",
        "driver_names": ["example.sys"],
        "sample_names": ["first.sys"],
    }
    assert all(a["to_ids"] is False for a in obj["Attribute"])
    assert lookup(OTHER) == {"results": {"Object": []}}


def test_file_input_and_cache_refresh(catalog):
    req = json.dumps(
        {
            "object": {
                "name": "file",
                "uuid": SOURCE,
                "Attribute": [
                    {"object_relation": "sha256", "type": "sha256", "value": SHA256},
                ],
            }
        }
    )
    assert len(module.handler(req)["results"]["Object"]) == 1
    (old,) = json.loads(catalog.read_text())
    new = dict(old, Id=str(UUID(int=3)), Tags=[], Category="malicious")
    replacement = catalog.with_suffix(".new")
    replacement.write_text(json.dumps([old, new]))
    replacement.replace(catalog)
    objects = module.handler(req)["results"]["Object"]
    assert len(objects) == 2
    assert all(obj["ObjectReference"][0]["referenced_uuid"] == SOURCE for obj in objects)
    replacement.write_text("invalid json")
    replacement.replace(catalog)
    assert "error" in module.handler(req)


def test_discovery_and_invalid_requests(catalog, monkeypatch):
    assert module.handler() is False
    assert module.introspection() == {
        "topics": ["Endpoint security", "Malware and file reputation", "Vulnerabilities and advisories"],
        "input": ["sha256", "file"],
        "format": "misp_standard",
        "output": [],
        "objects": ["annotation"],
        "analyst_data": False,
    }
    assert module.version()["module-type"] == ["expansion"]
    for digest in (SHA256[:-1], "g" * 64, None):
        assert "error" in lookup(digest)
    assert "error" in module.handler("null")
    catalog.unlink()
    assert "error" in lookup()
    monkeypatch.delenv("LOLDRIVERS_CATALOG_PATH")
    assert "error" in lookup()


def test_context_only_record_and_sample_scopes(catalog):
    (record,) = json.loads(catalog.read_text())
    context_record = dict(record, Id=str(UUID(int=4)), DetectionScope="context-only", ContextReason="research")
    record["KnownVulnerableSamples"] = [
        {"SHA256": SHA256, "Filename": "fixed.sys", "DetectionScope": "context-only", "ContextReason": "fixed"},
        {"SHA256": OTHER, "ResearchEvidence": {"DetectionScope": "context-only", "Filename": "observed.sys"}},
    ]
    catalog.write_text(json.dumps([record, context_record]))
    assert lookup(SHA256) == {"results": {"Object": []}}
    (match,) = lookup(OTHER)["results"]["Object"]
    assert match["ObjectReference"][0]["referenced_uuid"] == SOURCE
