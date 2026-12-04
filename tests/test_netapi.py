import json
from unittest.mock import patch

from misp_modules.modules.expansion import netapi

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"

# Answers of the live API on 2026-10-26, trimmed to the fields the module reads.
CHECK_LISTED_NOW = {
    "value": "000359.xyz",
    "type": "domain",
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "000359.xyz",
    "first_seen": "2023-02-25",
    "last_seen": "2026-10-26 01:05:27 UTC",
    "block_reason": "blackbook",
    "registrar": {"id": 1599, "name": "Alibaba Cloud Computing Ltd.", "brand_name": "Alibaba Cloud"},
}
CHECK_VIA_REGISTERED_DOMAIN = dict(CHECK_LISTED_NOW, value="www.000359.xyz")
CHECK_LISTED_PAST = {
    "value": "0-07.ru",
    "type": "domain",
    "listed_now": False,
    "listed_ever": True,
    "matched_value": "0-07.ru",
    "first_seen": "2019-12-18",
    "last_seen": "2019-12-25 00:00:00 UTC",
    "block_reason": "suspicious",
    "registrar": None,
}
CHECK_CLEAN = {"value": "github.com", "type": "domain", "listed_now": False, "listed_ever": False}
RANK_IN_TOP_1M = {"domain": "github.com", "in_top_1m": True, "rank": 11, "snapshot_date": "2026-10-26"}
RANK_NOT_IN_TOP_1M = {"domain": "000359.xyz", "in_top_1m": False, "rank": None, "snapshot_date": "2026-10-26"}
RANK_PAST_NOT_IN_TOP_1M = dict(RANK_NOT_IN_TOP_1M, domain="0-07.ru")
# Answers of the live API on 2026-11-04 for an address of the NetAPI Nightwatch IP feed and an unlisted one.
CHECK_IP_LISTED_NOW = {
    "value": "102.90.101.252",
    "type": "ip",
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "102.90.101.252",
    "first_seen": "2026-11-02",
    "last_seen": "2026-11-02 12:55:00 UTC",
    "block_reason": "NetAPI network sensors: service exploit",
    "registrar": None,
}
CHECK_IP_CLEAN = {"value": "8.8.8.8", "type": "ip", "listed_now": False, "listed_ever": False}


class MockResponse:
    def __init__(self, payload, status_code=200, headers=None):
        self.payload = payload
        self.status_code = status_code
        self.headers = headers or {}

    def json(self):
        if self.payload is None:
            raise ValueError("no JSON")
        return self.payload


def _query(value, type_="domain", config=None):
    attribute = {"type": type_, "value": value, "uuid": UUID}
    return json.dumps({"module": "netapi", "attribute": attribute, "config": config or {}})


def _api(check=None, rank=None, calls=None):
    """Return a requests.get replacement dispatching on the method parameter."""

    def _get(url, params=None, headers=None, timeout=None):
        if calls is not None:
            calls.append((url, dict(params or {}), dict(headers or {})))
        method = (params or {}).get("method")
        if method == "compromised-check":
            return check if isinstance(check, MockResponse) else MockResponse(check)
        if method == "domain-rank":
            return rank if isinstance(rank, MockResponse) else MockResponse(rank)
        return MockResponse({"error": {"code": "unknown_method", "message": "Unknown method."}}, 400)

    return _get


def _reputation(results):
    """The reputation object as {object_relation: value}, checked to point at the queried attribute."""
    (reputation,) = results["results"]["Object"]
    assert reputation["name"] == "reputation"
    assert [r["referenced_uuid"] for r in reputation["ObjectReference"]] == [UUID]
    return {a["object_relation"]: a["value"] for a in reputation["Attribute"]}


def _texts(results):
    """The two lines of the reputation text: the feed listing and the Top 1M rank."""
    return _reputation(results)["text"].split("\n")


def test_listed_domain_returns_the_listing_and_the_rank():
    with patch.object(netapi.requests, "get", _api(CHECK_LISTED_NOW, RANK_NOT_IN_TOP_1M)):
        results = netapi.handler(_query("000359.xyz"))

    reputation = _reputation(results)
    assert reputation["classification"] == "malicious"
    assert reputation["source"] == "NetAPI"
    assert reputation["list-name"] == "NetAPI compromised domains"
    assert reputation["first-seen"] == "2023-02-25T00:00:00+00:00"
    assert reputation["last-seen"] == "2026-10-26T01:05:27+00:00"
    (obj,) = results["results"]["Object"]
    assert obj["first_seen"] == reputation["first-seen"]
    assert obj["last_seen"] == reputation["last-seen"]
    assert reputation["link"] == "https://netapi.com/lookup-domain/000359.xyz/"

    listing, rank = _texts(results)
    assert listing.startswith("NetAPI compromised feed: 000359.xyz is listed now")
    assert "first seen 2023-02-25" in listing
    assert "reported by blackbook" in listing
    assert "registrar Alibaba Cloud" in listing
    assert "matched entry" not in listing
    assert rank == "NetAPI Top 1M: 000359.xyz is not in the NetAPI Top 1M"


def test_hostname_listed_through_its_registered_domain_says_so():
    """
    The feed matches a hostname through its registered domain. Presenting that as a listing
    of the hostname itself would overstate what the feed knows.
    """
    with patch.object(netapi.requests, "get", _api(CHECK_VIA_REGISTERED_DOMAIN, RANK_NOT_IN_TOP_1M)):
        results = netapi.handler(_query("www.000359.xyz", "hostname"))

    assert "matched entry: 000359.xyz (the registered domain)" in _texts(results)[0]
    # The listed entry is the registered domain, so the hostname gets the weaker verdict
    # and the link opens the entry that is actually listed.
    reputation = _reputation(results)
    assert reputation["classification"] == "suspicious"
    assert reputation["link"] == "https://netapi.com/lookup-domain/000359.xyz/"


def test_past_listing_is_not_reported_as_current():
    with patch.object(netapi.requests, "get", _api(CHECK_LISTED_PAST, RANK_PAST_NOT_IN_TOP_1M)):
        results = netapi.handler(_query("0-07.ru"))

    # A past listing is history, not a verdict on the value today.
    assert _reputation(results)["classification"] == "unknown"
    listing, rank = _texts(results)
    assert "listed in the past (last seen 2019-12-25), not in the current feed" in listing
    assert "reported by suspicious" in listing
    assert rank == "NetAPI Top 1M: 0-07.ru is not in the NetAPI Top 1M"


def test_a_clean_value_is_an_answer_not_an_error():
    """For a reputation lookup, never listed is a result the analyst needs to see."""
    with patch.object(netapi.requests, "get", _api(CHECK_CLEAN, RANK_IN_TOP_1M)):
        results = netapi.handler(_query("github.com"))

    reputation = _reputation(results)
    # Absence from a blocklist is no opinion, so it must not read as benign either.
    assert reputation["classification"] == "unknown"
    assert "first-seen" not in reputation and "last-seen" not in reputation
    assert reputation["link"] == "https://netapi.com/lookup-domain/github.com/"

    listing, rank = _texts(results)
    assert listing == "NetAPI compromised feed: github.com is not listed, now or in the past"
    assert rank == "NetAPI Top 1M: github.com is ranked #11 (snapshot of 2026-10-26)"


def test_an_unexpected_date_format_is_left_out_instead_of_failing():
    """pymisp refuses a datetime it cannot parse; the lookup must still answer."""
    odd_dates = dict(CHECK_LISTED_NOW, first_seen="Feb 2023", last_seen="2026-10-26T01:05:27Z")
    with patch.object(netapi.requests, "get", _api(odd_dates, RANK_NOT_IN_TOP_1M)):
        results = netapi.handler(_query("000359.xyz"))

    reputation = _reputation(results)
    assert "first-seen" not in reputation and "last-seen" not in reputation
    assert "first seen Feb 2023" in reputation["text"]


def test_url_is_looked_up_by_its_host():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_CLEAN, RANK_IN_TOP_1M, calls)):
        netapi.handler(_query("HTTPS://Sub.Example.COM:8443/login?x=1", "url"))
        netapi.handler(_query("example.org/path", "url"))

    values = [params.get("value") for _, params, _ in calls if params.get("method") == "compromised-check"]
    assert values == ["sub.example.com", "example.org"]


def test_domain_side_of_domain_ip_is_looked_up():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_CLEAN, RANK_IN_TOP_1M, calls)):
        netapi.handler(_query("github.com|140.82.121.4", "domain|ip"))

    assert calls[0][1]["value"] == "github.com"


def test_no_token_is_sent_unless_configured():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_CLEAN, RANK_IN_TOP_1M, calls)):
        netapi.handler(_query("github.com"))
        netapi.handler(_query("github.com", config={"api_token": "abc123"}))

    assert "Authorization" not in calls[0][2]
    assert calls[-1][2]["Authorization"] == "Bearer abc123"


def test_rejected_value_returns_the_api_message():
    rejected = MockResponse({"error": {"code": "invalid_value", "message": "Not a valid domain name."}}, 400)
    with patch.object(netapi.requests, "get", _api(rejected)):
        results = netapi.handler(_query("not_a_host"))

    assert results == {"error": "NetAPI lookup failed: Not a valid domain name."}


def test_rate_limit_reports_when_to_retry():
    limited = MockResponse(
        {"error": {"code": "rate_limited", "message": "Too many requests."}}, 429, {"Retry-After": "42"}
    )
    with patch.object(netapi.requests, "get", _api(limited)):
        results = netapi.handler(_query("github.com"))

    assert results["error"] == "NetAPI lookup failed: Too many requests. (retry after 42 s)"


def test_unreachable_api_degrades_to_an_error_instead_of_raising():
    def _down(url, params=None, headers=None, timeout=None):
        raise netapi.requests.exceptions.ConnectionError("connection refused")

    with patch.object(netapi.requests, "get", _down):
        results = netapi.handler(_query("github.com"))

    assert results["error"].startswith("NetAPI lookup failed: the NetAPI API could not be reached")


def test_a_failed_rank_lookup_keeps_the_listing():
    """The listing was obtained; losing it because the rank call failed would hide it."""
    with patch.object(netapi.requests, "get", _api(CHECK_LISTED_NOW, MockResponse(None, 502))):
        results = netapi.handler(_query("000359.xyz"))

    listing, rank = _texts(results)
    assert "is listed now" in listing
    assert rank == "NetAPI Top 1M rank unavailable: the NetAPI API returned HTTP 502 without JSON"


def test_unsupported_type_is_refused_without_a_request():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_CLEAN, calls=calls)):
        md5 = netapi.handler(_query("d41d8cd98f00b204e9800998ecf8427e", "md5"))
        email = netapi.handler(_query("user@example.com", "email-src"))

    assert md5 == email == {"error": "Unsupported attribute type."}
    assert calls == []


def test_listed_ip_returns_the_listing_without_a_rank():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_IP_LISTED_NOW, calls=calls)):
        results = netapi.handler(_query("102.90.101.252", "ip-src"))

    reputation = _reputation(results)
    assert reputation["classification"] == "malicious"
    assert reputation["list-name"] == "NetAPI compromised IPs"
    assert reputation["first-seen"] == "2026-11-02T00:00:00+00:00"
    assert reputation["last-seen"] == "2026-11-02T12:55:00+00:00"
    assert reputation["link"] == "https://netapi.com/lookup-ip/102.90.101.252/"

    (listing,) = _texts(results)
    assert listing.startswith("NetAPI compromised feed: 102.90.101.252 is listed now (seen within the last 48 hours)")
    assert "reported by NetAPI network sensors: service exploit" in listing
    # The Top 1M ranks domains, so an address costs a single request.
    assert [params["method"] for _, params, _ in calls] == ["compromised-check"]


def test_unlisted_ip_has_no_opinion():
    with patch.object(netapi.requests, "get", _api(CHECK_IP_CLEAN)):
        results = netapi.handler(_query("8.8.8.8", "ip-dst"))

    reputation = _reputation(results)
    assert reputation["classification"] == "unknown"
    assert reputation["text"] == "NetAPI compromised feed: 8.8.8.8 is not listed, now or in the past"


def test_url_with_an_ip_host_is_looked_up_by_the_address():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_IP_LISTED_NOW, calls=calls)):
        netapi.handler(_query("http://102.90.101.252:8080/bins/x86", "url"))

    assert [params.get("value") for _, params, _ in calls] == ["102.90.101.252"]


def test_private_and_reserved_addresses_are_not_sent():
    calls = []
    with patch.object(netapi.requests, "get", _api(CHECK_IP_CLEAN, calls=calls)):
        private = netapi.handler(_query("10.0.0.5", "ip-src"))
        loopback = netapi.handler(_query("127.0.0.1", "ip-dst"))
        documentation = netapi.handler(_query("http://192.0.2.10/payload.exe", "url"))
        ipv6 = netapi.handler(_query("http://[2001:db8::1]:8080/", "url"))

    expected = {"error": "Private, loopback and reserved addresses are not looked up."}
    assert private == loopback == documentation == ipv6 == expected
    assert calls == []


def test_results_are_not_correlated_and_not_flagged_for_ids():
    with patch.object(netapi.requests, "get", _api(CHECK_LISTED_NOW, RANK_NOT_IN_TOP_1M)):
        results = netapi.handler(_query("000359.xyz"))

    (input_attribute,) = results["results"]["Attribute"]
    assert (input_attribute["uuid"], input_attribute["value"]) == (UUID, "000359.xyz")
    for attribute in results["results"]["Object"][0]["Attribute"]:
        assert attribute["disable_correlation"] is True
        assert attribute["to_ids"] is False
