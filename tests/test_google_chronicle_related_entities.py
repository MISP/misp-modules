from misp_modules.modules.expansion import google_chronicle_related_entities as module
from tests.chronicle_helpers import BASE, END, START, api, check, fields, query


def test_relations():
    data = {
        "relatedEntities": [
            {"entity": {"domain": {"name": "example.org", "firstSeenTime": START}}},
            {"entity": {"asset": {"hostname": "pc", "firstSeenTime": END}}},
        ],
        "hasMoreEntities": True,
    }
    with api(data) as get:
        domain, device, note = module.handler(query("ip-src", "192.0.2.1"))["results"]["Object"]
    assert get.call_args.args == (BASE + ":findRelatedEntities",)
    assert get.call_args.kwargs["params"]["fieldAndValue.valueType"] == "ASSET_IP_ADDRESS"
    assert fields(domain)["domain"] == "example.org" and fields(device)["name"] == "pc"
    check(domain, START)
    check(device, END)
    assert "incomplete" in fields(note)["text"]
