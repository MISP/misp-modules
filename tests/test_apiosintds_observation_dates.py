import json
from unittest.mock import patch

from misp_modules.modules.expansion import apiosintds as module


def test_stix_observation_window_imports_as_referenced_annotation():
    source = {"type": "md5", "value": "a" * 32, "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    response = {
        "hash": {
            "list": {"file": "hashes", "date": "2024-02-01"},
            "items": [
                {
                    "item": source["value"],
                    "response": True,
                    "online_reports": {
                        "MISP_EVENT": "https://example.org/event",
                        "MISP_CSV": "https://example.org/csv",
                        "OSINTDS_REPORT": "https://example.org/report",
                        "STIX": "https://example.org/stix",
                        "STIXDETAILS": {
                            "tlp": "CLEAR",
                            "number_observed": 1,
                            "first_observed": "2024-01-01T04:05:06Z",
                            "last_observed": "2024-02-01T03:04:05Z",
                            "observed_time_frame": False,
                            "filename": "sample.bin",
                            "filesize": 123,
                            "mime_type": "application/octet-stream",
                        },
                    },
                }
            ],
        }
    }
    request = {"attribute": source, "config": {"STIX2_details": "yes"}}
    with patch.object(module.apiosintDS, "request", return_value=response):
        result = module.handler(json.dumps(request))
    (report,) = result["results"]["Object"]
    assert report["first_seen"] == "2024-01-01T04:05:06+00:00"
    assert report["last_seen"] == "2024-02-01T03:04:05+00:00"
    assert report["ObjectReference"][0]["referenced_uuid"] == source["uuid"]
    assert any(attr["value"] == "https://example.org/stix" for attr in result["results"]["Attribute"])
