from misp_modules.modules.expansion import google_chronicle_alert_entities as module
from tests.chronicle_helpers import BASE, PARENT, SHA, api, check, fields, query


def test_types():
    route = "/cases/123/caseAlerts/abc/involvedEntities"
    row = {
        "name": PARENT + route + "/1",
        "type": "ADDRESS",
        "identifier": "192.0.2.1",
        "internal": False,
        "additionalProperties": "private",
    }
    with api({"involvedEntities": [row, dict(row, type="FILEHASH", identifier=SHA), dict(row, type="USB")]}) as get:
        ip, file = module.handler(query("text", "123/abc"))["results"]["Object"]
    assert get.call_args.args == (BASE + route,)
    assert fields(file)["sha256"] == SHA and fields(ip)["ip"] == "192.0.2.1"
    assert "private" not in str(ip) and "False" in ip["comment"]
    check(ip)


def test_invalid_path():
    with api() as get:
        assert "error" in module.handler(query("text", "123/../x"))
        get.assert_not_called()
