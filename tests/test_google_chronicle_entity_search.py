from misp_modules.modules.expansion import google_chronicle_entity_search as module
from tests.chronicle_helpers import BASE, START, api, check, fields, query


def test_indicator():
    row = {"entity": {"user": {"userid": "alice", "firstSeenTime": START, "phoneNumbers": ["private"]}}}
    with api({"entities": [row]}) as get:
        (user,) = module.handler(query("text", "alice"))["results"]["Object"]
    assert get.call_args.args == (BASE + ":searchEntities",)
    assert get.call_args.kwargs["params"] == {"indicator": "alice"}
    assert fields(user)["username"] == "alice" and "private" not in str(user)
    check(user, START)
