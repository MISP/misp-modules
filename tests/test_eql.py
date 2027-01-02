import json

import pytest

from misp_modules.modules.expansion import eql


def _query(attribute_type, value):
    result = eql.handler(json.dumps({"module": "eql", attribute_type: value}))
    return result["results"][0]["values"]


@pytest.mark.parametrize(
    "attribute_type, value, expected",
    [
        ("ip-src", "192.0.2.1", 'network where source_address == "192.0.2.1"'),
        ("ip-dst", "192.0.2.1", 'network where destination_address == "192.0.2.1"'),
        ("filename", "evil.exe", 'file where file_name == "evil.exe"'),
    ],
)
def test_query_for_each_type(attribute_type, value, expected):
    assert _query(attribute_type, value) == expected


def test_backslashes_and_quotes_are_escaped():
    assert _query("filename", 'C:\\temp\\a"b.exe') == 'file where file_name == "C:\\\\temp\\\\a\\"b.exe"'


def test_unsupported_type_returns_error():
    assert "error" in eql.handler(json.dumps({"module": "eql", "domain": "example.com"}))
