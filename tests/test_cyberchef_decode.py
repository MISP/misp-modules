import base64
import json

import pytest

from misp_modules.modules.expansion import cyberchef_decode

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def run(value, encoding=None, **dates):
    request = {"attribute": {"type": "text", "value": value, "uuid": UUID, **dates}, "config": {"encoding": encoding}}
    return cyberchef_decode.handler(json.dumps(request))


@pytest.mark.parametrize(
    "value,encoding,expected",
    [
        ("aGVs bG8=", None, "hello"),
        ("68 65 6c 6c 6f", "hex", "hello"),
        ("104, 233 55357 56832", "charcode", "hé😀"),
    ],
)
def test_decoding_uses_an_annotation_and_source_observations(value, encoding, expected):
    result = run(value, encoding, first_seen="2026-03-04T00:00:00Z", last_seen="2026-03-04T01:00:00Z")
    (obj,) = result["results"]["Object"]
    assert obj["name"] == "annotation" and obj["ObjectReference"][0]["referenced_uuid"] == UUID
    assert obj["first_seen"] == "2026-03-04T00:00:00+00:00"
    assert obj["last_seen"] == "2026-03-04T01:00:00+00:00"
    text = next(a for a in obj["Attribute"] if a["object_relation"] == "text")
    assert text["value"] == expected and not text["to_ids"] and text["disable_correlation"]


def test_binary_is_preserved_as_attachment_and_undated_source_stays_undated():
    result = run("0041ff", "hex")
    (obj,) = result["results"]["Object"]
    attachment = next(a for a in obj["Attribute"] if a["object_relation"] == "attachment")
    assert base64.b64decode(attachment["data"]) == b"\x00A\xff"
    assert "first_seen" not in obj and "last_seen" not in obj


@pytest.mark.parametrize(
    "value,encoding",
    [
        ("h3", "hex"),
        ("/w==!", "base64"),
        ("65536", "charcode"),
        ("55357", "charcode"),
        ("x", "unknown"),
        (" " * 65537, None),
    ],
)
def test_invalid_encoded_values_error(value, encoding):
    assert "error" in run(value, encoding)
