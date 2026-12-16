from misp_modules.modules.expansion import google_chronicle_collection_entities as module
from tests.chronicle_helpers import BASE, END, START, api, check, query


def test_entity_and_risk():
    entity = {
        "entity": {"hostname": "pc"},
        "metric": {"firstSeen": START},
        "riskScore": {"riskScore": 12, "lastDetectionTime": END},
    }
    with api({"entityMetadata": [{"entity": entity}]}) as get:
        risk, device = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/threatCollections/123:fetchEntityMetadata",)
    assert device["ObjectReference"][0]["referenced_uuid"] == risk["uuid"]
    check(device, START)
    check(risk, last=END)
