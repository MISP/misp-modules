from misp_modules.modules.expansion import google_chronicle_collection_matches as module
from tests.chronicle_helpers import BASE, api, check, fields, query


def test_zero():
    with api(
        {
            "iocMatchMetadata": [
                {"threatCollection": "other", "iocMatchesCount": 2},
                {"threatCollection": "123", "iocMatchesCount": 0},
            ]
        }
    ) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/threatCollections:fetchIocMatchMetadata",)
    assert get.call_args.kwargs["params"] == {"threatCollections": ["123"]}
    assert fields(report)["summary"] == "Matches: 0"
    check(report)


def test_missing():
    with api({}):
        (note,) = module.handler(query())["results"]["Object"]
    assert "No matching" in fields(note)["text"]
