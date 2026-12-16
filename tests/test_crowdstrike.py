import json
from unittest.mock import Mock

import pytest

from misp_modules.lib import crowdstrike as falcon
from tests.crowdstrike_helpers import CONFIG, UTC, check_window, query


@pytest.mark.parametrize(
    "request_json",
    [
        False,
        "null",
        "{",
        "[]",
        "{}",
        query(kind="hostname"),
        query(" "),
        query("x" * 1025),
        query(config=[]),
        query(config=None),
        query(config={"api_id": "id", "apikey": " "}),
        query().replace("cbd38024", "bad"),
    ],
)
def test_invalid_requests_do_not_authenticate(request_json):
    service = Mock()
    result = falcon.expand(request_json, ["text"], service, Mock())
    assert result is False if request_json is False else "error" in result
    service.assert_not_called()


@pytest.mark.parametrize(
    "status,body",
    [
        (401, {}),
        (403, {}),
        (429, {}),
        (500, None),
        (200, None),
        (200, {"unexpected": True}),
        (200, {"resources": [None]}),
        (200, {"errors": [{"message": CONFIG["apikey"]}], "resources": []}),
    ],
)
def test_response_validation(status, body):
    with pytest.raises(falcon.FalconError) as error:
        falcon.resources({"status_code": status, "body": body})
    assert CONFIG["apikey"] not in str(error.value)
    if status != 200:
        assert str(status) in str(error.value)


def test_sdk_error_is_redacted():
    service = Mock(side_effect=RuntimeError(CONFIG["apikey"]))
    result = falcon.expand(query(), ["text"], service, Mock())
    assert CONFIG["apikey"] not in result["error"]
    service.assert_called_once_with(client_id=CONFIG["api_id"], client_secret=CONFIG["apikey"], timeout=15)


@pytest.mark.parametrize(
    "first,last,expected",
    [
        ("bad", 1704067200, (None, UTC)),
        ("2024-01-01T01:00:00+01:00", "2023-01-01", (UTC, None)),
        (None, None, (None, None)),
    ],
)
def test_record_times(first, last, expected):
    record = {"first_seen": first, "last_seen": last}
    obj = falcon.make_object("report", record, [("title", "Example")], "report")
    check_window(json.loads(obj.to_json()), *expected)
