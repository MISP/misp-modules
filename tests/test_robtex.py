import json
from unittest.mock import MagicMock, patch

import pytest

from misp_modules.modules.expansion import robtex

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
ROW = {
    "rrname": "example.org",
    "rrdata": "192.0.2.1",
    "rrtype": "A",
    "time_first": 1700000000,
    "time_last": 1700000020,
    "count": 2,
}


def query(kind="domain", value="Example.Org.", **config):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}, "config": config})


def test_forward_reads_ndjson_and_caps_number_of_matching_results():
    unrelated = dict(ROW, rrname="unrelated.example")
    other = dict(ROW, rrdata="192.0.2.2")
    body = "\n".join(json.dumps(r) for r in (unrelated, ROW, ROW, other)).encode()
    with patch.object(robtex, "_download", return_value=(body, "application/x-ndjson")) as get:
        result = robtex.handler(query(max_results=2))["results"]
    get.assert_called_once_with(f"{robtex.API_URL}/pdns/forward/example.org")
    records = result["Object"]
    assert [o["name"] for o in records] == ["passive-dns", "passive-dns"]
    assert records[0]["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert records[0]["last_seen"] == "2023-11-14T22:13:40+00:00"
    assert records[0]["ObjectReference"][0]["referenced_uuid"] == UUID


def test_reverse_reads_array_and_checks_ip():
    match = dict(ROW, rrdata="2001:0db8::1", rrtype="AAAA")
    with patch.object(robtex, "_download", return_value=(json.dumps([ROW, match]).encode(), "application/json")) as get:
        result = robtex.handler(query("ip-dst", "2001:db8::1"))["results"]
    get.assert_called_once_with(f"{robtex.API_URL}/pdns/reverse/2001%3Adb8%3A%3A1")
    assert len(result["Object"]) == 1


def test_ip_info_separates_network_context_from_dated_dns():
    body = json.dumps(
        {
            "status": "ok",
            "as": 64496,
            "asname": "Example ASN",
            "bgproute": "192.0.2.0/24",
            "country": "Example",
            "act": [{"o": "example.org", "t": 1700000000}],
            "pash": [{"o": "history.example.org"}],
        }
    ).encode()
    with patch.object(robtex, "_download", return_value=(body, "application/json")) as get:
        result = robtex.handler(query("ip-src", "192.0.2.1", mode="ip_info"))["results"]
    get.assert_called_once_with(f"{robtex.API_URL}/ipquery/192.0.2.1")
    assert [obj["name"] for obj in result["Object"]] == ["asn", "annotation", "domain-ip", "domain-ip"]
    asn, geo, current, history = result["Object"]
    assert current["first_seen"] == current["last_seen"] == "2023-11-14T22:13:20+00:00"
    assert all("first_seen" not in o and "last_seen" not in o for o in (asn, geo, history))


@pytest.mark.parametrize("lookup", [query(mode="reverse"), query("ip-dst", "fe80::1%eth0"), query(max_results=101)])
def test_invalid_requests_use_no_network(lookup):
    with patch.object(robtex, "_download") as get:
        assert "error" in robtex.handler(lookup)
    get.assert_not_called()


def test_download_bounds_and_no_data():
    response = MagicMock(status_code=404)
    response.__enter__.return_value = response
    with patch.object(robtex.requests, "get", return_value=response):
        result = robtex.handler(query())["results"]
        assert result["Object"] == [] and result["Attribute"][0]["uuid"] == UUID
        response.status_code = 200
        response.iter_content.return_value = [b"a" * (robtex.MAX_BODY + 1)]
        assert "more than 2 MiB" in robtex.handler(query())["error"]
