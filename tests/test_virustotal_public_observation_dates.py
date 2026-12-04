import json

import pytest
import vt

from misp_modules.modules.expansion import virustotal_public as module


@pytest.mark.parametrize("kind", ["file", "url", "domain"])
def test_submission_dates_are_used_for_virustotal_report_objects(kind):
    parser = module.VirusTotalParser(None, 1)
    report = vt.Object(kind, "example", {
        "first_submission_date": 1700000000,
        "last_submission_date": 1700001000,
        "last_modification_date": 1700002000,
    })
    parser.add_vt_report(report)
    (obj,) = json.loads(parser.misp_event.to_json())["Object"]
    assert obj["name"] == "virustotal-report"
    if kind in ("file", "url"):
        assert obj["first_seen"] == "2023-11-14T22:13:20+00:00"
        assert obj["last_seen"] == "2023-11-14T22:30:00+00:00"
    else:
        assert "first_seen" not in obj
        assert "last_seen" not in obj
