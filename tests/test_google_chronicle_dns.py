from misp_modules.modules.expansion import google_chronicle_dns as module
from tests.chronicle_helpers import BASE, START, api, check, fields, query


def test_answers():
    answer = {"name": "Example.org.", "type": 1, "data": "192.0.2.1"}
    dns = {
        "answers": [
            answer,
            dict(answer, name="other.org"),
            dict(answer, type=28),
            dict(answer, type=5, data="alias.example.org."),
        ]
    }
    with api({"events": [{"udm": {"metadata": {"eventTimestamp": START}, "network": {"dns": dns}}}]}) as get:
        a, cname = module.handler(query("domain", "example.org"))["results"]["Object"]
    assert get.call_args.args == (BASE + ":udmSearch",)
    assert (
        get.call_args.kwargs["params"]["query"]
        == 'network.dns.answers.name = "example.org" nocase OR network.dns.answers.name = "example.org." nocase'
    )
    assert fields(a)["rrname"] == "example.org" and fields(cname)["rrtype"] == "CNAME"
    check(a, START, START)


def test_address():
    dns = {"answers": [{"name": "example.org", "type": 28, "data": "2001:db8::1"}]}
    with api({"events": [{"udm": {"network": {"dns": dns}}}]}):
        (answer,) = module.handler(query("ip-dst", "2001:db8::1"))["results"]["Object"]
    assert fields(answer)["rrtype"] == "AAAA"
