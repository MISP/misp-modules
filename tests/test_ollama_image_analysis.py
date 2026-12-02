import base64
import json
from io import BytesIO
from unittest.mock import Mock, patch

import pytest
import requests
from PIL import Image

from misp_modules.modules.expansion import ollama_image_analysis as module

SOURCE = "c50ac49d-aed9-4724-a534-09f7c4697496"


def image_data(format="PNG", size=(10, 10)):
    with BytesIO() as buffer:
        Image.new("RGB", size).save(buffer, format=format)
        return base64.b64encode(buffer.getvalue()).decode()


@pytest.fixture
def request_data(monkeypatch):
    monkeypatch.delenv("MISP_OLLAMA_URL", raising=False)
    return {"attribute": {"type": "attachment", "uuid": SOURCE, "value": "test.png", "data": image_data()}}


@pytest.fixture
def post():
    with patch.object(module.requests, "Session") as session:
        yield session.return_value.__enter__.return_value.post


def reply(values):
    response = Mock(status_code=200)
    response.json.return_value = {"message": {"content": json.dumps(values)}, "done_reason": "stop"}
    return response


def test_default_description(request_data, post):
    post.return_value = reply({"description": "A black square."})
    (obj,) = module.handler(json.dumps(request_data))["results"]["Object"]
    assert obj["name"] == "image-analysis"
    assert obj["template_uuid"] == module._template()["uuid"]
    assert {(a["object_relation"], a["value"]) for a in obj["Attribute"]} == {
        ("description", "A black square."),
        ("engine", "Ollama"),
        ("model", "ornith-1.5:9b"),
    }
    assert all(not a["to_ids"] and a["disable_correlation"] for a in obj["Attribute"])
    (reference,) = obj["ObjectReference"]
    assert reference["referenced_uuid"] == SOURCE and reference["relationship_type"] == "derived-from"
    assert post.call_args.args == ("http://127.0.0.1:11434/api/chat",)
    params = post.call_args.kwargs
    assert params["allow_redirects"] is False
    assert params["timeout"] == (5, 120)
    assert params["json"]["model"] == "ornith-1.5:9b"
    assert params["json"]["stream"] is False
    (message,) = params["json"]["messages"]
    assert message["images"] == [request_data["attribute"]["data"]]


def test_both_with_custom_model_and_endpoint(request_data, post, monkeypatch):
    monkeypatch.setenv("MISP_OLLAMA_URL", "https://vision.example.test/ollama/")
    request_data["config"] = {"mode": "both", "model": "another-vision:latest", "timeout": "30"}
    request_data["data"] = request_data["attribute"].pop("data")
    post.return_value = reply({"description": "A sign.", "ocr-text": "Röute 66\nClosed"})
    (obj,) = module.handler(json.dumps(request_data))["results"]["Object"]
    attrs = {a["object_relation"]: a["value"] for a in obj["Attribute"]}
    assert attrs["ocr-text"] == "Röute 66\nClosed"
    assert attrs["description"] == "A sign."
    assert attrs["model"] == "another-vision:latest"
    assert post.call_args.args == ("https://vision.example.test/ollama/api/chat",)
    params = post.call_args.kwargs
    assert params["timeout"] == (5, 30)
    assert params["json"]["format"]["required"] == ["description", "ocr-text"]
    post.assert_called_once()


@pytest.mark.parametrize("text", ["No parking\nAfter 6 PM", ""])
def test_ocr_only(request_data, post, text):
    request_data["config"] = {"mode": "ocr"}
    post.return_value = reply({"ocr-text": text})
    objects = module.handler(json.dumps(request_data))["results"]["Object"]
    if text:
        assert {a["object_relation"]: a["value"] for a in objects[0]["Attribute"]}["ocr-text"] == text
    else:
        assert objects == []


@pytest.mark.parametrize("format", ["JPEG", "WEBP"])
def test_other_image_formats(request_data, post, format):
    request_data["attribute"]["data"] = image_data(format)
    post.return_value = reply({"description": "A black square."})
    assert module.handler(json.dumps(request_data))["results"]["Object"]


@pytest.mark.parametrize("data", [None, "invalid!", "YWJjZA=="])
def test_rejects_non_images_before_query(request_data, post, data):
    request_data["attribute"]["data"] = data
    assert "error" in module.handler(json.dumps(request_data))
    post.assert_not_called()


@pytest.mark.parametrize("setting, value", [("MAX_BYTES", 1), ("MAX_PIXELS", 50)])
def test_image_limits(request_data, post, monkeypatch, setting, value):
    monkeypatch.setattr(module, setting, value)
    assert "exceeds" in module.handler(json.dumps(request_data))["error"]
    post.assert_not_called()


@pytest.mark.parametrize("config", [{"mode": False}, {"mode": "bad"}, {"timeout": 300}, {"model": False}])
def test_bad_configuration(request_data, post, config):
    request_data["config"] = config
    assert "error" in module.handler(json.dumps(request_data))
    post.assert_not_called()


@pytest.mark.parametrize("outcome", [requests.Timeout(), Mock(status_code=302), Mock(status_code=404), reply({})])
def test_fails_cleanly_on_ollama_error(request_data, post, outcome):
    if isinstance(outcome, Exception):
        post.side_effect = outcome
    else:
        post.return_value = outcome
    assert "error" in module.handler(json.dumps(request_data))


def test_rejects_animation_before_query(request_data, post):
    first = Image.new("RGB", (10, 10), "white")
    second = Image.new("RGB", (10, 10), "black")
    with BytesIO() as buffer:
        first.save(buffer, format="PNG", save_all=True, append_images=[second], duration=100)
        request_data["attribute"]["data"] = base64.b64encode(buffer.getvalue()).decode()
    assert "single-frame" in module.handler(json.dumps(request_data))["error"]
    post.assert_not_called()


def test_rejects_truncated_model_output(request_data, post):
    post.return_value = reply({"description": "Incomplete."})
    post.return_value.json.return_value["done_reason"] = "length"
    assert "output limit" in module.handler(json.dumps(request_data))["error"]
