from misp_modules.modules.expansion import google_chronicle_ioc_sightings as module
from tests.chronicle_helpers import ALPHA, END, PARENT, START, api, check, query


def test_local_dates():
    row = {"name": PARENT + "/iocs/one", "artifactIndicator": {"domain": "example.org"}}
    with api({"iocs": [row, row]}, post=True), api({"firstSeenTime": START, "lastSeenTime": END}) as get:
        (report,) = module.handler(query("domain", "example.org"))["results"]["Object"]
    get.assert_called_once()
    assert get.call_args.args == (ALPHA + "/iocs/one:findFirstAndLastSeen",)
    check(report, START, END)


def test_wrong_tenant():
    with (
        api({"iocs": [{"name": "elsewhere/iocs/one", "artifactIndicator": {"domain": "example.org"}}]}, post=True),
        api() as get,
    ):
        assert "error" in module.handler(query("domain", "example.org"))
        get.assert_not_called()


def test_last_only():
    with api({"lastSeenTime": END}):
        (report,) = module.handler(query())["results"]["Object"]
    check(report, last=END)
