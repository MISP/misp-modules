import base64
import json

import pytest

from misp_modules.modules.import_mod import url_import


def _relations(fields):
    data = base64.b64encode(b"https://www.example.com/path?q=1").decode()
    result = url_import.handler(json.dumps({"data": data, **fields}))
    return {attribute["object_relation"] for attribute in result["results"]["Object"][0]["Attribute"]}


@pytest.mark.parametrize("value", ["1", 1, True])
def test_scheme_is_included_when_the_option_is_checked(value):
    assert "scheme" in _relations({"config": {"include_scheme": value}})


@pytest.mark.parametrize(
    "fields",
    [
        {"config": {"include_scheme": "0"}},
        {"config": {"include_scheme": 0}},
        {"config": {"include_scheme": None}},
        {"config": {}},
        {"config": None},
        {},
    ],
)
def test_scheme_is_left_out_otherwise(fields):
    assert "scheme" not in _relations(fields)
