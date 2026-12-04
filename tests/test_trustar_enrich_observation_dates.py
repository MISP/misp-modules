from unittest.mock import patch

from trustar import Indicator

from misp_modules.modules.expansion import trustar_enrich


def test_native_trustar_dates_use_sighting_metadata():
    source = {"type": "ip-src", "value": "192.0.2.1", "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8"}
    metadata = Indicator(
        value=source["value"],
        type="IP",
        first_seen=1700000000000,
        last_seen=1700001000,
    )
    with patch.object(trustar_enrich, "TruStar"):
        parser = trustar_enrich.TruSTARParser(source, {})
    parser.parse_indicator_summary(source["value"], None, metadata)
    (report,) = parser.get_results()["results"]["Object"]
    assert report["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert report["last_seen"] == "2023-11-14T22:30:00+00:00"
