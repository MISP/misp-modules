import json
from unittest.mock import Mock

import pytest
import requests
from pymisp import MISPObject

from misp_modules.modules.expansion import libretranslate

SOURCE_UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ORIGINAL = "Bonjour, Montréal !\nComment ça va ?"
TRANSLATED = "Hello, Montréal!\nHow are you?"
BASE_URL = "http://libretranslate:5000"


def query(config=None, **overrides):
    attribute = {"type": "text", "value": ORIGINAL, "uuid": SOURCE_UUID, **overrides}
    settings = {"url": BASE_URL, **(config or {})}
    return libretranslate.handler(json.dumps({"attribute": attribute, "config": settings}))


def relations(result):
    (translation,) = result["results"]["Object"]
    return {attribute["object_relation"]: attribute["value"] for attribute in translation["Attribute"]}


@pytest.fixture
def post(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"translatedText": TRANSLATED, "detectedLanguage": {"language": "fr"}}
    post = Mock(return_value=response)
    monkeypatch.setattr(libretranslate.requests, "post", post)
    return post


def test_default_request_and_misp_translation_object(post):
    result = query()
    post.assert_called_once_with(
        f"{BASE_URL}/translate",
        json={"q": ORIGINAL, "source": "auto", "target": "en", "format": "text"},
        timeout=30,
        allow_redirects=False,
    )
    assert relations(result) == {
        "original-text": ORIGINAL,
        "translated-text": TRANSLATED,
        "original-language": "fr",
        "translation-language": "en",
        "translation-service": "LibreTranslate",
        "translation-type": "Automated translation",
    }

    (translation,) = result["results"]["Object"]
    assert translation["name"] == "translation"
    assert all(not field["to_ids"] and field["disable_correlation"] for field in translation["Attribute"])
    (reference,) = translation["ObjectReference"]
    assert reference["referenced_uuid"] == SOURCE_UUID
    assert reference["relationship_type"] == "derived-from"
    parsed = MISPObject("translation", strict=True)
    parsed.from_dict(**translation)
    parsed.to_json(strict=True)


@pytest.mark.parametrize("attribute_type", libretranslate.introspection()["input"])
def test_explicit_languages_and_api_key_on_prefixed_instance(post, attribute_type):
    result = query(
        {
            "url": "https://translate.example.org/libretranslate/",
            "api_key": "test-key",
            "source_language": " fr ",
            "target_language": "de",
        },
        type=attribute_type,
    )
    assert post.call_args.args == ("https://translate.example.org/libretranslate/translate",)
    assert post.call_args.kwargs["json"] == {
        "q": ORIGINAL,
        "source": "fr",
        "target": "de",
        "format": "text",
        "api_key": "test-key",
    }
    assert relations(result)["original-language"] == "fr"
    assert relations(result)["translation-language"] == "de"


def test_missing_detected_language_keeps_translation(post):
    post.return_value.json.return_value = {"translatedText": TRANSLATED}
    assert "original-language" not in relations(query())


@pytest.mark.parametrize(
    "config",
    [
        {"url": ""},
        {"url": "file:///translate"},
        {"url": "https://name:secret@example.org"},
        {"url": "https://example.org:invalid"},
        {"url": "https://example.org/base?secret=value"},
        {"url": "https://example.org/#fragment"},
        {"source_language": 1},
        {"target_language": "auto"},
        {"api_key": []},
    ],
)
def test_invalid_configuration_sends_no_request(post, config):
    assert "error" in query(config)
    post.assert_not_called()


@pytest.mark.parametrize(
    "overrides",
    [{"value": "  "}, {"value": None}, {"type": "url"}, {"uuid": "invalid"}, {"deleted": "1"}],
)
def test_invalid_attributes_send_no_request(post, overrides):
    assert "error" in query(**overrides)
    post.assert_not_called()


@pytest.mark.parametrize("status", [307, 400, 403, 429, 500])
def test_http_errors_do_not_surface_response_bodies(post, status):
    post.return_value.status_code = status
    assert query() == {"error": f"LibreTranslate returned HTTP {status}."}
    post.return_value.json.assert_not_called()


@pytest.mark.parametrize("failure", [requests.Timeout, requests.ConnectionError])
def test_transport_errors_do_not_surface_request_details(post, failure):
    post.side_effect = failure("secret request details")
    assert "secret" not in query()["error"]


@pytest.mark.parametrize("response", [{}, [], {"translatedText": []}, {"translatedText": " "}])
def test_invalid_translation_returns_an_error(post, response):
    post.return_value.json.return_value = response
    assert query() == {"error": "LibreTranslate did not return translated text."}


def test_invalid_json_response(post):
    post.return_value.json.side_effect = ValueError("invalid JSON")
    assert query() == {"error": "LibreTranslate returned invalid JSON."}
