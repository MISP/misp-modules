import json
from pathlib import Path
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import hashdd

QUERY = Path(__file__).with_name("bodyhashdd.json").read_bytes()
MD5 = json.loads(QUERY)["md5"]


@pytest.fixture
def get():
    with patch.object(hashdd.requests, "get") as get:
        response = requests.Response()
        response.status_code = 200
        get.return_value = response
        yield get


@pytest.mark.parametrize("level", ["Known", "Unknown"])
def test_known_level_is_a_hover_result(get, level):
    body = {"result": "SUCCESS", "message": None, "hash": MD5, "knownlevel": level}
    get.return_value._content = json.dumps(body).encode()
    query = json.dumps({"module": "hashdd", "md5": MD5.lower()})
    assert hashdd.handler(query) == {"results": [{"types": ["text"], "values": level}]}
    get.assert_called_once_with(f"https://api.hashdd.com/v1/knownlevel/nsrl/{MD5}", timeout=(5, 10))


@pytest.mark.parametrize(
    "query", [b"invalid", b"null", b"{}", b'{"md5": 123}', b'{"md5": "abc"}', json.dumps({"md5": "x" * 32})]
)
def test_invalid_input_never_reaches_hashdd(get, query):
    assert hashdd.handler() is False
    assert hashdd.handler(query)["error"]
    get.assert_not_called()


@pytest.mark.parametrize(
    "failure,expected", [(requests.Timeout("private"), "timed out"), (requests.ConnectionError("private"), "reach")]
)
def test_transport_errors(get, failure, expected):
    get.side_effect = failure
    error = hashdd.handler(QUERY)["error"]
    assert expected in error
    assert "private" not in error


def test_http_error_is_independent_of_later_requests(get):
    get.return_value.status_code = 503
    error = hashdd.handler(QUERY)
    assert "503" in error["error"]
    assert hashdd.handler("{}") == {"error": "Hash value is missing."}
    assert "503" in error["error"]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>Unavailable</html>",
        b"null",
        b"[]",
        b"{}",
        b'{"result":"SUCCESS"}',
        b'{"result":"SUCCESS","knownlevel":null}',
        b'{"result":"SUCCESS","knownlevel":" "}',
        b'{"result":"SUCCESS","knownlevel":["Known"]}',
        b'{"result":"ERROR","message":"private"}',
        b'{"result":"ERROR","knownlevel":"Known"}',
    ],
)
def test_failed_or_malformed_reply_is_a_module_error(get, body):
    get.return_value._content = body
    result = hashdd.handler(QUERY)
    assert set(result) == {"error"}
    assert "hashdd" in result["error"].lower()
    assert "private" not in result["error"]
