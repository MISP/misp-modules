import pytest

from misp_modules.modules.expansion import bitdefender_similar_emails as module
from tests.gravityzone_helpers import BASE, END, ID, OTHER, START, api, check, fields, query


def test_similarity_pages():
    row = {
        "_id": ID,
        "mailId": "opaque=",
        "subject": "Test",
        "to": ["a@example.org"],
        "from": "b@example.org",
        "receivedTime": START,
        "similarityHash": "sample",
        "userId": "private",
    }
    second = dict(row, _id=OTHER, mailId="other", lastSeen=END)
    with api(dict(success=True, emails=[row], total=2), dict(success=True, emails=[second], total=2)) as post:
        ref, match = module.handler(query("text", "opaque="))["results"]["Object"]
    assert len(post.call_args_list) == 2
    for i, call in enumerate(post.call_args_list, 1):
        assert call.args[0] == BASE + "/v1.0/jsonrpc/incidents"
        data = call.kwargs["json"]
        assert data["method"] == "getSimilarEmails"
        assert data["params"] == {"emailId": "opaque=", "page": i, "perPage": 100}
    assert fields(match) == {"from": "b@example.org", "to": "a@example.org", "subject": "Test"}
    assert "reference" in ref["comment"] and "similar email" in match["comment"]
    assert "private" not in str(ref) and "sample" in ref["comment"]
    check(ref, START, START)
    check(match, last=END)


@pytest.mark.parametrize("value", ["0", "<RFC@example.org>", "bad id"])
def test_invalid_id(value):
    with api() as post:
        assert "error" in module.handler(query("text", value))
        post.assert_not_called()


def test_unsuccessful_lookup():
    with api({"success": False, "emails": [], "total": 0}):
        assert "error" in module.handler(query())
