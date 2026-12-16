from misp_modules.modules.expansion import google_chronicle_soar_entity as module
from tests.chronicle_helpers import BASE, PARENT, api, check, fields, query


def test_soar():
    row = {
        "name": PARENT + "/uniqueEntities/123",
        "identifier": "pc",
        "type": "HOSTNAME",
        "suspicious": False,
        "properties": [{"value": "private"}],
    }
    with api(row) as get:
        (report,) = module.handler(query())["results"]["Object"]
    assert get.call_args.args == (BASE + "/uniqueEntities/123",)
    assert fields(report)["title"] == "pc" and "suspicious: False" in fields(report)["summary"]
    assert "private" not in str(report)
    check(report)
