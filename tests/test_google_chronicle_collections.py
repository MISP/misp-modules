from misp_modules.modules.expansion import google_chronicle_collections as module
from tests.chronicle_helpers import BASE, PARENT, START, api, check, fields, query


def test_collections():
    row = {
        "name": PARENT + "/threatCollections/id",
        "displayName": "Test",
        "executiveSummary": "Brief",
        "content": "private",
        "createTime": START,
    }
    with api({}, {"threatCollections": [row]}) as get:
        (report,) = module.handler(query("text", "iocAssociations/abc"))["results"]["Object"]
    assert get.call_args.args == (BASE + "/threatCollections:fetchRelated",)
    assert get.call_args.kwargs["params"]["iocAssociation"] == PARENT + "/iocAssociations/abc"
    assert "private" not in str(report) and "Brief" in fields(report)["summary"]
    check(report)


def test_bad_path():
    with api() as get:
        assert "error" in module.handler(query("text", "threatCollections/../other"))
        get.assert_not_called()
