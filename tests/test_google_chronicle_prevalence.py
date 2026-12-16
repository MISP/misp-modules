from misp_modules.modules.expansion import google_chronicle_prevalence as module
from tests.chronicle_helpers import START, api, check, fields, query


def test_counts():
    with api(
        {
            "prevalenceResult": [{"prevalenceTime": START, "count": 0}],
            "tpdPrevalenceResult": [{"prevalenceTime": START, "count": 4}],
        }
    ) as get:
        a, b = module.handler(query("ip-dst", "192.0.2.1"))["results"]["Object"]
    params = get.call_args.kwargs["params"]
    assert params["returnPrevalence"] == "true" and params["fieldAndValue.valueType"] == "RESOLVED_IP_ADDRESS"
    assert fields(a)["summary"].endswith("0") and fields(b)["summary"].endswith("4")
    check(a)
