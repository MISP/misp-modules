import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import breachspider

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
CPE = "cpe:2.3:o:moxa:eds-518a_firmware:3.5:*:*:*:*:*:*:*"
CVE = {
    "cve_id": "CVE-2024-9137",
    "description": "The affected product lacks an authentication check.",
    "scoring": {"cvss": {"score": 9.4, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H"}},
    "exploitation": {"kev_flagged": False},
    "patch": {"fixed_in": {"product": "EDS-518A Series", "version": "3.11.2"}},
    "temporal": {"published_at": "2024-10-14T09:15:04+00:00", "modified_at": None},
    "references": {
        "breachspider_url": "https://breachspider.com/ics-cve/CVE-2024-9137",
        "vendor_advisories": [{"url": "https://www.moxa.com/mpsa-241156"}],
    },
}
FINDING = {
    **CVE,
    "applicability": "CONFIRMED_AFFECTED",
    "affected_range": {
        "is_range": True,
        "version_start": "1.0",
        "version_start_inclusive": True,
        "version_end": "3.11",
        "version_end_inclusive": True,
        "source": {"document": "CVE record"},
    },
    "fix": {"action": "upgrade to 3.11.2"},
}


def _device(cves, status="resolved", assessment="1 confirmed.", **extra):
    resolution = {"status": status}
    if status == "resolved":
        resolution.update(vendor={"name": "Moxa"}, product={"name": "EDS-518A"})
    return {"data": {"results": [{"resolution": resolution, "assessment": assessment, "cves": cves, **extra}]}}


DATE = "Sat, 05 Dec 2026 03:40:12 GMT"
OBSERVED = "2026-12-05T03:40:12+00:00"


class MockResponse:
    def __init__(self, payload, status_code=200, reason="OK", headers=None):
        self.payload = payload
        self.status_code = status_code
        self.reason = reason
        self.headers = {"Date": DATE} if headers is None else headers

    def json(self):
        if self.payload is None:
            raise requests.JSONDecodeError("Expecting value", "", 0)
        return self.payload


def _run(response, value=CPE, type_="cpe", **config):
    query = {"attribute": {"type": type_, "value": value, "uuid": UUID}, "config": {"api_key": "k", **config}}
    with patch.object(breachspider.requests, "request", side_effect=[response]) as call:
        return breachspider.handler(json.dumps(query)), call


def _objects(result, name):
    return [obj for obj in result["results"].get("Object", []) if obj["name"] == name]


def _values(misp_object, relation):
    return [a["value"] for a in misp_object["Attribute"] if a["object_relation"] == relation]


def test_cpe():
    result, call = _run(MockResponse(_device([FINDING, {**FINDING, "applicability": "LIKELY_NOT_AFFECTED"}])))

    assert call.call_args.kwargs["headers"]["Authorization"] == "Bearer k"
    asset = call.call_args.kwargs["json"]["assets"][0]
    assert (asset["vendor"], asset["product"], asset["version"]) == ("moxa", "eds-518a_firmware", "3.5")
    [vulnerability] = _objects(result, "vulnerability")
    assert _values(vulnerability, "id") == ["CVE-2024-9137"]
    assert _values(vulnerability, "references") == [
        "https://www.moxa.com/mpsa-241156",
        "https://breachspider.com/ics-cve/CVE-2024-9137",
    ]
    assert (
        vulnerability["comment"]
        == "Confirmed for this version. Affected versions: from 1.0 up to and including 3.11 (source: CVE record). "
        "Fix: upgrade to 3.11.2"
    )
    assert vulnerability["ObjectReference"][0]["referenced_uuid"] == UUID
    [annotation] = _objects(result, "annotation")
    assert _values(annotation, "text") == ["Assessed as Moxa EDS-518A, version 3.5. 1 confirmed."]


def test_cpe_not_identified_is_not_clean():
    result, _ = _run(MockResponse(_device([], "unresolved", "Not assessed.", needs_review=True)))
    assert not _objects(result, "vulnerability")
    assert _values(_objects(result, "annotation")[0], "text") == ["Not assessed. This result needs review."]


def test_cpe_truncation_is_reported():
    result, _ = _run(MockResponse(_device([FINDING, {**FINDING, "cve_id": "CVE-2024-9404"}])), max_cves="1")
    assert len(_objects(result, "vulnerability")) == 1
    assert "Only the 1 most urgent CVEs are included." in _values(_objects(result, "annotation")[0], "text")[0]


def test_vulnerability():
    result, call = _run(MockResponse({"data": CVE}), "cve-2024-9137", "vulnerability")
    assert call.call_args.args == ("GET", "https://breachspider.com/api/v1/cves/CVE-2024-9137")
    assert _objects(result, "vulnerability")[0]["comment"] == "Fixed in 3.11.2 for EDS-518A Series"
    assert not _objects(result, "annotation")


@pytest.mark.parametrize(
    "cpe, expected",
    [
        ("cpe:/o:moxa:eds-518a_firmware:3.5", ("moxa", "eds-518a_firmware", "3.5")),
        (r"cpe:2.3:a:vendor:a\:b\+c:1.0\(2\):sp1:*:*:*:*:*:*", ("vendor", "a:b+c", "1.0(2) sp1")),
    ],
)
def test_parse_cpe(cpe, expected):
    assert breachspider.parse_cpe(cpe) == expected


@pytest.mark.parametrize(
    "type_, value",
    [
        ("cpe", "cpe:2.3:o:moxa:eds-518a_firmware:*:*:*:*:*:*:*:*"),
        ("cpe", "cpe:2.3:h:moxa:eds-518a:-:*:*:*:*:*:*:*"),
        ("cpe", "moxa"),
        ("vulnerability", "GHSA-xxxx"),
    ],
)
def test_unusable_input_sends_nothing(type_, value):
    result, call = _run(None, value, type_)
    assert "error" in result
    call.assert_not_called()


def test_errors():
    body = {"error": {"message": "Invalid API key"}}
    assert _run(MockResponse(body, 401))[0] == {"error": "BreachSpider API error 401: Invalid API key"}
    assert _run(MockResponse(None, 502, "Bad Gateway"))[0] == {"error": "BreachSpider API error 502: Bad Gateway"}
    assert "Could not reach" in _run(requests.ConnectionError())[0]["error"]
    assert _run(None, api_key="")[0] == {"error": "A BreachSpider API key is required."}
    assert "max_cves" in _run(None, max_cves="many")[0]["error"]


def _seen(result):
    return {(obj["name"], obj.get("first_seen"), obj.get("last_seen")) for obj in result["results"]["Object"]}


def test_observation_times_device():
    result, _ = _run(MockResponse(_device([FINDING])))
    assert _seen(result) == {("annotation", OBSERVED, OBSERVED), ("vulnerability", OBSERVED, OBSERVED)}


def test_observation_times_vulnerability_are_not_publication_dates():
    result, _ = _run(MockResponse({"data": CVE}), "CVE-2024-9137", "vulnerability")
    assert _seen(result) == {("vulnerability", OBSERVED, OBSERVED)}
    published = [a["value"] for o in result["results"]["Object"] for a in o["Attribute"] if a["object_relation"] == "published"]
    assert published and OBSERVED not in published[0]


def test_observation_time_without_date_header_is_utc_now():
    from datetime import datetime, timezone

    before = datetime.now(timezone.utc).replace(microsecond=0)
    result, _ = _run(MockResponse({"data": CVE}, headers={}), "CVE-2024-9137", "vulnerability")
    seen = datetime.fromisoformat(result["results"]["Object"][0]["first_seen"])
    assert seen.tzinfo is not None and before <= seen <= datetime.now(timezone.utc)
