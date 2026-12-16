from misp_modules.modules.expansion import google_chronicle_related_iocs as module
from tests.chronicle_helpers import BASE, PARENT, START, api, check, fields, query


def test_related():
    row = {"name": PARENT + "/iocs/id", "artifactIndicator": {"domain": "example.org"}, "discoveryTime": START}
    with api({"iocs": [row], "nextPageToken": "a"}, {}, {}, {}, {}, {}) as get:
        report, domain, note = module.handler(query("text", "threatCollections/c"))["results"]["Object"]
    assert get.call_count == 6 and get.call_args.args == (BASE + "/iocs:fetchRelated",)
    assert get.call_args.kwargs["params"]["threatCollection"] == PARENT + "/threatCollections/c"
    assert fields(domain)["domain"] == "example.org" and "incomplete" in fields(note)["text"]
    check(report, START)


def test_reject_bare_id():
    with api() as get:
        assert "error" in module.handler(query())
        get.assert_not_called()
