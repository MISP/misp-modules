import json
from unittest.mock import Mock

import pytest

from misp_modules.modules.import_mod import taxii21

SAMPLE_STIX_INDICATOR = {
    "type": "indicator",
    "spec_version": "2.1",
    "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
    "created": "2026-01-01T00:00:00.000Z",
    "modified": "2026-01-01T00:00:00.000Z",
    "pattern": "[ipv4-addr:value = '198.51.100.1']",
    "pattern_type": "stix",
    "valid_from": "2026-01-01T00:00:00.000Z",
}


def test_introspection_and_version_expose_verify_ssl():
    introspection = taxii21.introspection()
    verify_cfg = introspection["userConfig"]["verify_ssl"]
    assert verify_cfg["type"] == "Boolean"
    assert verify_cfg["checked"] == "True"
    assert "SSL" in verify_cfg["message"]

    version = taxii21.version()
    assert "verify_ssl" in version["config"]


@pytest.mark.parametrize("raw_value", [None, "", "   ", True, 1, "true", "True", "TRUE", " 1 ", " true "])
def test_parse_verify_ssl_truthy_and_defaults(raw_value):
    assert taxii21._parse_verify_ssl(raw_value) is True


@pytest.mark.parametrize("raw_value", [None, "", "   ", True, 1, "true", "True", "TRUE", " 1 ", " true "])
def test_get_config_verify_ssl_truthy_and_defaults(raw_value):
    parsed = taxii21._get_config(
        {
            "url": "https://taxii.example/api/collections/1/",
            "verify_ssl": raw_value,
        }
    )
    assert parsed.verify_ssl is True


def test_get_config_verify_ssl_omitted_defaults_true():
    parsed = taxii21._get_config({"url": "https://taxii.example/api/collections/1/"})
    assert parsed.verify_ssl is True


@pytest.mark.parametrize("raw_value", [False, 0, "false", "False", "FALSE", " 0 ", " false "])
def test_get_config_verify_ssl_falsy(raw_value):
    parsed = taxii21._get_config(
        {
            "url": "https://taxii.example/api/collections/1/",
            "verify_ssl": raw_value,
        }
    )
    assert parsed.verify_ssl is False


@pytest.mark.parametrize("raw_value", ["maybe", "yes", "no", 2, -1, 1.0, 0.0, [], {}])
def test_get_config_verify_ssl_invalid_raises_config_error(raw_value):
    with pytest.raises(taxii21.ConfigError, match="verify_ssl"):
        taxii21._get_config(
            {
                "url": "https://taxii.example/api/collections/1/",
                "verify_ssl": raw_value,
            }
        )


def test_config_namedtuple_defaults_verify_ssl_to_true():
    cfg = taxii21.Config(
        "https://taxii.example/api/collections/1/",
        None,
        None,
        "2.1",
        None,
        None,
        1000,
        None,
        None,
    )
    assert cfg.verify_ssl is True


@pytest.mark.parametrize(
    ("include_key", "verify_ssl_input", "expected_verify"),
    [
        (False, None, True),
        (True, None, True),
        (True, True, True),
        (True, "true", True),
        (True, False, False),
        (True, "false", False),
        (True, "0", False),
    ],
)
def test_handler_passes_verify_to_collection(monkeypatch, include_key, verify_ssl_input, expected_verify):
    collection_instance = Mock()
    collection_cls = Mock(return_value=collection_instance)
    monkeypatch.setattr(taxii21.taxii2client, "Collection", collection_cls)
    monkeypatch.setattr(
        taxii21.taxii2client,
        "as_pages",
        Mock(return_value=[{"objects": [SAMPLE_STIX_INDICATOR]}]),
    )

    config = {
        "url": "https://taxii.example/api/collections/1/",
        "username": "alice",
        "password": "secret",
    }
    if include_key:
        config["verify_ssl"] = verify_ssl_input

    result = taxii21.handler(json.dumps({"config": config}))

    collection_cls.assert_called_once_with(
        "https://taxii.example/api/collections/1/",
        user="alice",
        password="secret",
        verify=expected_verify,
    )
    assert "results" in result
    assert any(attr["value"] == "198.51.100.1" for attr in result["results"]["Attribute"])


def test_handler_rejects_invalid_verify_ssl(monkeypatch):
    monkeypatch.setattr(taxii21, "misperrors", dict(taxii21.misperrors))
    collection_cls = Mock()
    monkeypatch.setattr(taxii21.taxii2client, "Collection", collection_cls)

    result = taxii21.handler(
        json.dumps(
            {
                "config": {
                    "url": "https://taxii.example/api/collections/1/",
                    "verify_ssl": "not-a-bool",
                }
            }
        )
    )

    assert "error" in result
    assert "verify_ssl" in result["error"]
    collection_cls.assert_not_called()
