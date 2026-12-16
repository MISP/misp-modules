from misp_modules.modules.expansion import trellix_real_protect as module
from tests.trellix_helpers import END, TIME, UTC, api, check, fields, query


def test_associations():
    def sample(char, last):
        return {"attributes": {"samplemd5": char * 32, "lastseen": last}}

    first = {"data": [sample("a", TIME), sample("B", TIME)], "links": {"next": "?page[offset]=abc"}}
    with api(first, {"data": [sample("b", TIME), sample("c", END)]}) as send:
        a, b = module.handler(query("md5", "a" * 32))["results"]["Object"]
    assert send.call_args.args[1].endswith("/realprotect/v2/staticAssociations")
    assert send.call_args.kwargs["params"]["samplemd5"] == "a" * 32
    assert fields(a)["md5"] == "b" * 32 and fields(b)["md5"] == "c" * 32
    check(a, last=UTC)
    check(b, last=END)


def test_malformed_sample():
    with api({"data": [{"attributes": {"samplemd5": "wrong"}}]}):
        assert "error" in module.handler(query("md5", "a" * 32))
