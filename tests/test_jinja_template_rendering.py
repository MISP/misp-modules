import json

import pytest

from misp_modules.modules.expansion import jinja_template_rendering


def render(text):
    return jinja_template_rendering.handler(json.dumps({"module": "jinja_template_rendering", "text": text}))


def test_render():
    result = render(json.dumps({"template": "Hello {{ name }}", "data": {"name": "MISP"}}))
    assert result == {"results": [{"types": ["text"], "values": ["Hello MISP"]}]}


def test_default_template():
    assert render("{}")["results"][0]["values"] == [jinja_template_rendering.default_template]


@pytest.mark.parametrize("text", ["plain text", "[1]", "1", "null"])
def test_input_that_is_not_a_json_object(text):
    result = render(text)
    assert list(result) == ["error"]
    assert "JSON object" in result["error"]


@pytest.mark.parametrize(
    "template, reason",
    [
        ("{{ name ", "unexpected end of template"),
        ("{{ 1 / 0 }}", "division by zero"),
        ("{{ a.b.c }}", "'a' is undefined"),
    ],
)
def test_template_errors_are_reported(template, reason):
    result = render(json.dumps({"template": template, "data": {}}))
    assert list(result) == ["error"]
    assert reason in result["error"]
