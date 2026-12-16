from misp_modules.modules.expansion import google_chronicle_udm_search as module
from tests.chronicle_helpers import BASE, END, SHA, START, api, check, fields, query


def test_search():
    udm = {
        "metadata": {"eventType": "TEST", "eventTimestamp": START, "ingestedTimestamp": END, "productName": "Example"},
        "principal": {"hostname": "pc", "process": {"commandLine": "private"}},
        "target": {"file": {"sha256": SHA}},
    }
    with api({"events": [{"udm": udm}], "moreDataAvailable": True}) as get:
        report, device, file, note = module.handler(query("sha256", SHA))["results"]["Object"]
    assert get.call_args.args == (BASE + ":udmSearch",)
    params = get.call_args.kwargs["params"]
    assert f'target.file.sha256 = "{SHA}" nocase' in params["query"] and params["limit"] == 50
    assert "private" not in str(device) and "incomplete" in fields(note)["text"]
    assert file["ObjectReference"][0]["referenced_uuid"] == report["uuid"]
    check(file, START, START)
    check(report, START, START)


def test_email():
    with api({}) as get:
        assert "error" in module.handler(query("email-src", 'a"@example.org'))
        get.assert_not_called()
        module.handler(query("email-dst", "a@example.org"))
        assert get.call_args.kwargs["params"]["query"] == 'network.email.to = "a@example.org" nocase'


def test_domain_in_remote_hostname():
    event = {"udm": {"metadata": {"eventType": "NETWORK_CONNECTION"}, "target": {"hostname": "example.org"}}}
    with api({"events": [event]}) as get:
        report, host = module.handler(query("domain", "EXAMPLE.org"))["results"]["Object"]
    predicates = get.call_args.kwargs["params"]["query"].split(" OR ")
    assert set(predicates) == {
        f'{role}.{path} = "example.org" nocase'
        for role in ("principal", "src", "target")
        for path in ("domain.name", "hostname")
    }
    assert fields(host)["name"] == "example.org"
    check(report)
