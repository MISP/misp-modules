import pytest

from misp_modules.modules.expansion import symantec_history as module
from tests.symantec_helpers import START, api, check, fields, query


def test_distinct_timelines():
    data = {
        "network": "example.org",
        "categorizationHistory": [{"updated": "2024-05-22T00:00:00Z", "categories": [{"name": "Internet", "id": 38}]}],
        "threatRiskLevelHistory": [{"level": 0, "updated": "2024-05-22T01:00:00+01:00"}, {"level": 6}],
    }
    with api(data) as request:
        category, zero, six = module.handler(query("domain", "example.org"))["results"]["Object"]
    assert request.call_args.args[1].endswith("/v1/threat-intel/insight/network/history/example.org")
    assert fields(category)["text"].endswith("Internet (38)")
    assert fields(zero)["text"].endswith("Risk level: 0")
    assert fields(category)["modification-date"] == fields(zero)["modification-date"] == START
    assert "modification-date" not in fields(six)
    for obj in (category, zero, six):
        check(obj)


def test_ipv6_history():
    with api(
        {"network": "2001:db8::1", "threat_risk_level_history": [{"level": 2, "first_seen": "2024-05-22"}]}
    ) as request:
        (obj,) = module.handler(query("ip-src", "2001:db8::1", region="cbx-eu"))["results"]["Object"]
    assert request.call_args.args[1].endswith("/common/threat-intel/v1/insight/network/history/%5B2001%3Adb8%3A%3A1%5D")
    check(obj, START)


@pytest.mark.parametrize("rows", ["invalid", [{"level": "bad"}]])
def test_bad_history(rows):
    with api({"network": "example.org", "threatRiskLevelHistory": rows}):
        assert "error" in module.handler(query("hostname", "example.org"))
