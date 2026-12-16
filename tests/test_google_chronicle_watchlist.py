from misp_modules.modules.expansion import google_chronicle_watchlist as module
from tests.chronicle_helpers import ALPHA, END, api, check, fields, query


def test_membership():
    row = {"entity": {"hostname": "PC", "user": {"userid": "private"}}, "metric": {"lastSeen": END}}
    with api({"entities": [{"entity": {"hostname": "pc2"}}], "nextPageToken": "a"}, {"entities": [row]}) as get:
        (note,) = module.handler(query("hostname", "pc", watchlist="list"))["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/watchlists/list:listEntities",)
    assert "private" not in str(note) and "Matched" in fields(note)["text"]
    assert "pc" not in str(get.call_args.kwargs["params"])
    check(note, last=END)


def test_missing_setting():
    with api() as get:
        assert "error" in module.handler(query("hostname", "pc"))
        get.assert_not_called()
