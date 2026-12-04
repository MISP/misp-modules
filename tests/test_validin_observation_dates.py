import json

from pymisp import MISPObject

from misp_modules.modules.expansion.validin import _add_time_attributes


def test_passive_dns_observation_epochs_are_serialized_in_utc():
    obj = MISPObject("domain-ip")
    _add_time_attributes(obj, {"first_seen": 1700000000, "last_seen": 1700001000})
    result = json.loads(obj.to_json())
    assert result["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert result["last_seen"] == "2023-11-14T22:30:00+00:00"
