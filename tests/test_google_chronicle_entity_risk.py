from misp_modules.modules.expansion import google_chronicle_entity_risk as module
from tests.chronicle_helpers import ALPHA, END, START, api, check, fields, query


def test_risk():
    row = {
        "entityIndicator": {"assetIpAddress": "192.0.2.1"},
        "riskScore": 0,
        "detectionsCount": 2,
        "lastDetectionTime": END,
        "riskWindow": {"startTime": START},
    }
    with api({"entityRiskScores": [row, dict(row, entityIndicator={"assetIpAddress": "192.0.2.11"})]}) as get:
        (report,) = module.handler(query("ip-dst", "192.0.2.1"))["results"]["Object"]
    assert get.call_args.args == (ALPHA + "/entityRiskScores:query",)
    assert get.call_args.kwargs["params"]["filter"] == 'entityIndicator.asset_ip_address="192.0.2.1"'
    assert "riskScore: 0" in fields(report)["summary"]
    check(report, last=END)


def test_literal():
    with api() as get:
        assert "error" in module.handler(query("email-src", 'a"@example.org'))
        get.assert_not_called()
