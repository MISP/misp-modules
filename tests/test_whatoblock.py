import io
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from requests.structures import CaseInsensitiveDict

from misp_modules.modules.expansion import whatoblock

# Answers recorded from the API in December 2026. The addresses of malicious and suspicious hosts are replaced
# with documentation addresses (RFC 5737, RFC 3849) and the fields the module does not read are left out.
FIXTURES = Path(__file__).parent / "fixtures" / "whatoblock"
KEY = "test-key-0000"


@pytest.fixture(autouse=True)
def no_held_keys():
    whatoblock.held_keys.clear()
    yield
    whatoblock.held_keys.clear()


@pytest.fixture(autouse=True)
def fixed_now():
    # The recorded answers are from December 2026; valid_until is compared with this time.
    with patch.object(whatoblock, "utc_now", return_value=datetime(2026, 12, 22, 12, tzinfo=timezone.utc)):
        yield


def make_response(status, content, headers=None):
    response = requests.Response()
    response.status_code = status
    response.headers = CaseInsensitiveDict(headers or {})
    response.raw = io.BytesIO(content)
    return response


def recorded(name, **changes):
    record = json.loads((FIXTURES / name).read_text())
    body = record["body"]
    body.update(changes)
    return make_response(record["status"], json.dumps(body).encode(), record["headers"])


def query(value="192.0.2.10", attribute_type="ip-src", taxonomy_tags=None, **extra):
    config = {"api_key": KEY}
    if taxonomy_tags is not None:
        config["taxonomy_tags"] = taxonomy_tags
    return json.dumps({"module": "whatoblock", attribute_type: value, "config": config, **extra})


def run(*answers, **kwargs):
    with (
        patch.object(whatoblock.requests, "get", side_effect=[recorded(a) for a in answers]) as get,
        patch.object(whatoblock.time, "sleep") as sleep,
    ):
        result = whatoblock.handler(query(**kwargs))
    return result, get, sleep


def address_row(result):
    return result["results"][-1]


def rows_of(result, attribute_type):
    return [row for row in result["results"] if row["types"] == [attribute_type]]


def verdict_tags(row):
    return [tag for tag in row["tags"] if tag.startswith("whatoblock:verdict=")]


def test_discovery():
    assert whatoblock.handler(False) is False
    assert whatoblock.introspection()["input"] == ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"]
    assert "format" not in whatoblock.introspection()
    meta = whatoblock.version()
    assert meta["config"] == whatoblock.moduleconfig
    assert list(meta["config"]) == ["api_key", "taxonomy_tags"]
    assert meta["config"]["api_key"]["redacted"] is True
    assert meta["config"]["api_key"]["description"]
    assert isinstance(meta["config"]["taxonomy_tags"], str)
    assert meta["module-type"] == ["expansion"]
    assert meta["data-source"] == "external"


def test_request_sends_the_key_in_a_header():
    _, get, _ = run("malicious-c2-server.json")
    (url,), kwargs = get.call_args
    assert url == "https://api.whatoblock.com/v1/ip/192.0.2.10"
    assert KEY not in url
    assert kwargs["headers"]["X-API-Key"] == KEY
    assert kwargs["headers"]["User-Agent"] == "whatoblock-misp/" + whatoblock.moduleinfo["version"]
    assert kwargs["headers"]["Idempotency-Key"]
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True
    # A short connect, and the module stops a second before the timeout MISP sends (10 seconds when it sends none).
    connect, read = kwargs["timeout"]
    assert connect == whatoblock.CONNECT_TIMEOUT
    assert read <= 9


def test_malicious_c2_server():
    result, _, _ = run("malicious-c2-server.json")
    row = address_row(result)
    assert row["types"] == ["ip-src"] and row["values"] == ["192.0.2.10"]
    assert row["tags"] == [
        'whatoblock:verdict="malicious"',
        'whatoblock:reason="c2_server"',
        'whatoblock:reason="malicious_behaviour"',
        'whatoblock:reason="scanning"',
    ]
    # By default only whatoblock tags are managed, so tags of other taxonomies are never taken off.
    assert set(row["remove_tags"]) == whatoblock.WHATOBLOCK_TAGS - set(row["tags"])
    assert 'whatoblock:verdict="suspicious"' in row["remove_tags"]
    assert not any(tag.startswith(("ioc:", "rsit:", "tor:", "false-positive:")) for tag in row["remove_tags"])
    [text] = rows_of(result, "text")
    assert text["values"] == ["192.0.2.10 malicious: c2_server, malicious_behaviour, scanning"]
    assert text["comment"] == "whatoblock IP Intelligence, valid until 2027-01-05T02:00:00Z"
    [link] = rows_of(result, "link")
    assert link["values"] == ["https://whatoblock.com/tcp-udp-scanner/ip?q=192.0.2.10"]
    assert "tags" not in text and "tags" not in link


def test_malicious_c2_server_with_taxonomy_tags():
    result, _, _ = run("malicious-c2-server.json", taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="malicious"',
        'whatoblock:reason="c2_server"',
        'whatoblock:reason="malicious_behaviour"',
        'whatoblock:reason="scanning"',
        'ioc:artifact-state="malicious"',
        'rsit:malicious-code="c2-server"',
        'rsit:intrusion-attempts="exploit"',
        'rsit:information-gathering="scanner"',
        'rsit:intrusion-attempts="brute-force"',
    ]
    assert set(row["remove_tags"]) == (whatoblock.WHATOBLOCK_TAGS | whatoblock.TAXONOMY_TAGS) - set(row["tags"])


def test_malicious_c2_download():
    result, _, _ = run("malicious-c2-download.json", taxonomy_tags="1")
    tags = address_row(result)["tags"]
    assert 'rsit:malicious-code="infected-system"' in tags
    assert 'rsit:malicious-code="c2-server"' in tags
    assert 'ioc:artifact-state="malicious"' in tags


def test_suspicious_malicious_earlier_is_context_only():
    result, _, _ = run("suspicious-malicious-earlier.json", value="198.51.100.30", taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="suspicious"',
        'whatoblock:reason="malicious_earlier"',
        'whatoblock:reason="scanning"',
        'rsit:information-gathering="scanner"',
    ]
    # The reasons it had while malicious stay out of the tags and go into the text.
    assert 'ioc:artifact-state="malicious"' in row["remove_tags"]
    assert 'whatoblock:verdict="malicious"' in row["remove_tags"]
    assert 'rsit:malicious-code="infected-system"' in row["remove_tags"]
    [text] = rows_of(result, "text")
    assert text["values"] == [
        "198.51.100.30 suspicious: malicious_earlier, scanning; earlier c2_download, malicious_behaviour"
    ]


def test_suspicious_exploit_attempt():
    result, _, _ = run("suspicious-exploit-attempt.json", taxonomy_tags="true")
    tags = address_row(result)["tags"]
    assert 'rsit:intrusion-attempts="exploit"' in tags
    assert 'ioc:artifact-state="malicious"' not in tags


def test_suspicious_tor_exit():
    result, _, _ = run("suspicious-tor-exit.json", value="203.0.113.50", taxonomy_tags="true")
    tags = address_row(result)["tags"]
    assert 'tor:tor-relay-type="exit-relay"' in tags
    assert 'whatoblock:reason="tor_exit"' in tags
    assert 'whatoblock:verdict="suspicious"' in tags


def test_ipv6_without_evidence_url():
    result, get, _ = run("suspicious-ipv6.json", value="2001:db8:4287::1", attribute_type="ip-dst")
    assert get.call_args.args[0].endswith("/v1/ip/2001:db8:4287::1")
    assert rows_of(result, "link") == []
    assert address_row(result)["values"] == ["2001:db8:4287::1"]
    assert 'whatoblock:verdict="suspicious"' in address_row(result)["tags"]


@pytest.mark.parametrize(
    "fixture,value,reason",
    [
        ("known-service-allowlisted.json", "192.0.2.53", "allowlisted"),
        ("known-service-web-crawler.json", "198.51.100.66", "web_crawler"),
    ],
)
def test_known_service_suppresses(fixture, value, reason):
    result, _, _ = run(fixture, value=value)
    assert address_row(result)["tags"] == ['whatoblock:verdict="known_service"', f'whatoblock:reason="{reason}"']
    result, _, _ = run(fixture, value=value, taxonomy_tags="true")
    row = address_row(result)
    assert row["tags"] == [
        'whatoblock:verdict="known_service"',
        f'whatoblock:reason="{reason}"',
        'false-positive:risk="high"',
    ]
    assert 'ioc:artifact-state="malicious"' in row["remove_tags"]
    assert 'rsit:information-gathering="scanner"' in row["remove_tags"]


@pytest.mark.parametrize("taxonomy_tags", [None, "true"])
def test_not_globally_routable(taxonomy_tags):
    result, get, _ = run("not-seen-private.json", value="10.1.2.3", taxonomy_tags=taxonomy_tags)
    get.assert_called_once()
    assert len(result["results"]) == 1
    row = address_row(result)
    assert row["tags"] == ['whatoblock:verdict="not_seen"', 'whatoblock:reason="not_globally_routable"']
    assert 'whatoblock:reason="not_globally_routable"' not in row["remove_tags"]


@pytest.mark.parametrize("taxonomy_tags", [None, "true"])
def test_not_seen_keeps_only_its_verdict_tag(taxonomy_tags):
    result, _, _ = run("not-seen.json", value="203.0.113.129", taxonomy_tags=taxonomy_tags)
    assert len(result["results"]) == 1
    row = address_row(result)
    assert row["tags"] == ['whatoblock:verdict="not_seen"']
    assert 'whatoblock:verdict="malicious"' in row["remove_tags"]
    assert ('ioc:artifact-state="malicious"' in row["remove_tags"]) is (taxonomy_tags == "true")


@pytest.mark.parametrize("fixture", sorted(p.name for p in FIXTURES.glob("[!e]*.json")))
@pytest.mark.parametrize("taxonomy_tags", [None, "true"])
def test_every_answer_has_exactly_one_verdict_tag(fixture, taxonomy_tags):
    result, _, _ = run(fixture, taxonomy_tags=taxonomy_tags)
    row = address_row(result)
    assert len(verdict_tags(row)) == 1
    assert set(whatoblock.WHATOBLOCK_TAGS) - set(row["tags"]) <= set(row["remove_tags"])
    assert not set(row["tags"]) & set(row["remove_tags"])


@pytest.mark.parametrize("value", ["false", "0", "", "FALSE", "off"])
def test_taxonomy_tags_off(value):
    result, _, _ = run("malicious-c2-server.json", taxonomy_tags=value)
    assert all(tag.startswith("whatoblock:") for tag in address_row(result)["tags"])


def test_taxonomy_tags_needs_true_or_false():
    with patch.object(whatoblock.requests, "get") as get:
        result = whatoblock.handler(query(taxonomy_tags="maybe"))
    get.assert_not_called()
    assert result == {"error": "Plugin.Enrichment_whatoblock_taxonomy_tags must be true or false."}


def test_address_with_port():
    result, get, _ = run("malicious-c2-server.json", value="192.0.2.10|23", attribute_type="ip-dst|port")
    assert get.call_args.args[0].endswith("/v1/ip/192.0.2.10")
    row = address_row(result)
    assert row["types"] == ["ip-dst|port"] and row["values"] == ["192.0.2.10|23"]


def test_unknown_reason_is_not_tagged():
    response = recorded("suspicious-malicious-earlier.json", reasons=["malicious_earlier", "scanning", "new_reason"])
    with patch.object(whatoblock.requests, "get", return_value=response):
        result = whatoblock.handler(query(value="198.51.100.30"))
    assert not any("new_reason" in tag for tag in address_row(result)["tags"])
    assert "new_reason" in rows_of(result, "text")[0]["values"][0]


def test_rate_limited_is_retried_once():
    result, get, sleep = run("error-rate-limited.json", "malicious-c2-server.json")
    assert get.call_count == 2
    sleep.assert_called_once_with(1)
    assert address_row(result)["tags"][0] == 'whatoblock:verdict="malicious"'
    # The retry carries the same Idempotency-Key, so the API counts the lookup once.
    first, second = (c.kwargs["headers"]["Idempotency-Key"] for c in get.call_args_list)
    assert first == second


def test_each_lookup_has_its_own_idempotency_key():
    _, first, _ = run("malicious-c2-server.json")
    _, second, _ = run("malicious-c2-server.json")
    assert first.call_args.kwargs["headers"]["Idempotency-Key"] != second.call_args.kwargs["headers"]["Idempotency-Key"]


def test_rate_limited_twice_is_an_error():
    result, get, _ = run("error-rate-limited.json", "error-rate-limited.json")
    assert get.call_count == 2
    assert result == {
        "error": "whatoblock API 429 rate_limited: Too many requests. Try again after the indicated delay."
    }


def test_unavailable_is_retried_when_the_wait_fits_the_timeout():
    result, get, sleep = run("error-unavailable.json", "not-seen.json", value="203.0.113.129")
    assert get.call_count == 2
    sleep.assert_called_once_with(5)
    assert "results" in result


def test_no_retry_beyond_the_misp_timeout():
    result, get, sleep = run("error-unavailable.json", timeout=4)
    assert get.call_count == 1
    sleep.assert_not_called()
    assert result["error"].startswith("whatoblock API 503 unavailable")


@pytest.mark.parametrize(
    "fixture,message",
    [
        ("error-quota-exhausted.json", "whatoblock API 429 quota_exhausted: The lookup allowance is used up."),
        ("error-unauthorized.json", "whatoblock API 401 unauthorized: Valid authentication is required."),
        ("error-invalid-ip.json", "whatoblock API 400 invalid_ip: Send one valid IPv4 or IPv6 address."),
    ],
)
def test_refusals_are_errors_never_clean(fixture, message):
    result, get, sleep = run(fixture)
    assert get.call_count == 1
    sleep.assert_not_called()
    assert set(result) == {"error"}
    assert result["error"].startswith(message)
    assert KEY not in result["error"]


def test_connection_error_is_retried_once():
    with patch.object(whatoblock.requests, "get", side_effect=requests.ConnectionError("reset")) as get:
        result = whatoblock.handler(query())
    assert get.call_count == 2
    assert result == {"error": "whatoblock API not reachable (ConnectionError)"}
    first, second = (c.kwargs["headers"]["Idempotency-Key"] for c in get.call_args_list)
    assert first == second


def test_dropped_connection_then_answer():
    answers = [requests.ConnectionError("reset"), recorded("malicious-c2-server.json")]
    with patch.object(whatoblock.requests, "get", side_effect=answers) as get:
        result = whatoblock.handler(query())
    assert get.call_count == 2
    assert address_row(result)["tags"][0] == 'whatoblock:verdict="malicious"'


@pytest.mark.parametrize("error", [requests.ReadTimeout("slow"), requests.ConnectTimeout("no route")])
def test_timeout_is_not_retried(error):
    # A timeout has used the time MISP gives the module, so the module answers with its own error at once.
    with patch.object(whatoblock.requests, "get", side_effect=error) as get:
        result = whatoblock.handler(query(timeout=30))
    assert get.call_count == 1
    connect, read = get.call_args.kwargs["timeout"]
    assert connect == whatoblock.CONNECT_TIMEOUT
    assert read == pytest.approx(29, abs=0.5)
    assert result == {"error": "whatoblock API did not answer in time"}


def test_connection_error_without_time_left_is_not_retried():
    with patch.object(whatoblock.requests, "get", side_effect=requests.ConnectionError("reset")) as get:
        result = whatoblock.handler(query(timeout=1))
    assert get.call_count == 1
    assert result == {"error": "whatoblock API not reachable (ConnectionError)"}


@pytest.mark.parametrize("status", [500, 502, 504, 520, 522, 524])
def test_server_error_without_json_is_unavailable(status):
    # Without Retry-After the API asks for a backoff of about 30 seconds, more than the module has: no retry.
    with (
        patch.object(whatoblock.requests, "get", return_value=make_response(status, b"<html>error</html>")) as get,
        patch.object(whatoblock.time, "sleep") as sleep,
    ):
        assert whatoblock.handler(query()) == {"error": f"whatoblock API {status} unavailable"}
    get.assert_called_once()
    sleep.assert_not_called()

    # With a Retry-After that fits, it is tried once more.
    failed = make_response(status, b"<html>error</html>", {"Retry-After": "1"})
    with (
        patch.object(whatoblock.requests, "get", side_effect=[failed, recorded("not-seen.json")]) as get,
        patch.object(whatoblock.time, "sleep") as sleep,
    ):
        result = whatoblock.handler(query(value="203.0.113.129"))
    assert get.call_count == 2
    sleep.assert_called_once_with(1)
    assert "results" in result


def test_proxy_refusal_without_json():
    refused = make_response(407, b"<html>proxy authentication required</html>")
    with patch.object(whatoblock.requests, "get", return_value=refused) as get:
        assert whatoblock.handler(query()) == {"error": "whatoblock API 407"}
    get.assert_called_once()


@pytest.mark.parametrize("content", [b"[1, 2, 3]", b'{"verdict": "unknown"}', b'{"ip": "192.0.2.10"}'])
def test_answer_without_verdict_is_an_error(content):
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, content)):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent an answer without a verdict"}


@pytest.mark.parametrize(
    "content", [b"<html>gateway</html>", b'{"ip": "192.0.2.10", "verdict": "mal', b"", b"\xff\xfe"]
)
def test_answer_that_is_not_json_is_malformed(content):
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, content)):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent a malformed answer"}


NESTED_JSON = b"[" * 100000 + b"]" * 100000


def test_answer_nested_too_deep_is_malformed():
    real_loads = json.loads

    def loads(text, *args, **kwargs):
        if isinstance(text, bytes):
            raise RecursionError
        return real_loads(text, *args, **kwargs)

    with (
        patch.object(whatoblock.requests, "get", return_value=make_response(200, b"[[]]")),
        patch.object(whatoblock.json, "loads", side_effect=loads),
    ):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent a malformed answer"}


def test_deeply_nested_answer_is_an_error():
    # Python 3.14 and later read this depth, older versions stop with RecursionError.
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, NESTED_JSON)):
        assert whatoblock.handler(query()) in (
            {"error": "whatoblock API sent a malformed answer"},
            {"error": "whatoblock API sent an answer without a verdict"},
        )


@pytest.mark.parametrize("status", [429, 503])
def test_refusal_nested_too_deep_is_an_error(status):
    refused = make_response(status, NESTED_JSON, {"Retry-After": "120"})
    with (
        patch.object(whatoblock.requests, "get", return_value=refused) as get,
        patch.object(whatoblock.time, "sleep"),
    ):
        result = whatoblock.handler(query())
    get.assert_called_once()
    expected = "rate_limited" if status == 429 else "unavailable"
    assert result == {"error": f"whatoblock API {status} {expected}"}


@pytest.mark.parametrize("valid_until", ["2026-12-15T01:00:00Z", "2026-12-22T12:00:00Z", "soon", "2027-01-05T02:00:00"])
def test_no_valid_until_once_it_has_passed(valid_until):
    # An answer is served until the next snapshot, so its valid_until can lie in the past; unreadable ones are left out.
    later = recorded("malicious-c2-server.json", valid_until=valid_until)
    with patch.object(whatoblock.requests, "get", return_value=later):
        [text] = rows_of(whatoblock.handler(query()), "text")
    assert text["comment"] == "whatoblock IP Intelligence"


@pytest.mark.parametrize("key", ["test-key-\u2019", "test-key-\u00e9", "test\nkey", "test-key-\x7f"])
def test_key_with_impossible_characters_makes_no_request(key):
    request = json.loads(query())
    request["config"]["api_key"] = key
    with patch.object(whatoblock.requests, "get") as get:
        result = whatoblock.handler(json.dumps(request))
    get.assert_not_called()
    assert result == {"error": "The whatoblock API key holds characters no key has. Copy it again from your profile."}


@pytest.mark.parametrize("wait,hold", [("120", 120), ("3540", 900)])
def test_hourly_limit_holds_the_key(wait, hold):
    # A long Retry-After on rate_limited: the other attributes of an Enrich event job would be refused as well.
    body = json.dumps({"code": "rate_limited", "message": "Too many requests."}).encode()
    with patch.object(whatoblock.requests, "get", return_value=make_response(429, body, {"Retry-After": wait})) as get:
        first = whatoblock.handler(query())
        second = whatoblock.handler(query(value="203.0.113.129"))
    get.assert_called_once()
    assert first == {"error": "whatoblock API 429 rate_limited: Too many requests."}
    assert second == {"error": first["error"] + " (answer to an earlier lookup with this key, no request sent)"}
    [(until, _)] = whatoblock.held_keys.values()
    assert until - time.monotonic() == pytest.approx(hold, abs=2)


def test_401_without_json_holds_the_key():
    # A proxy on the way may answer 401 without the API's JSON body: the key is held all the same.
    with patch.object(whatoblock.requests, "get", return_value=make_response(401, b"<html>401</html>")) as get:
        first = whatoblock.handler(query())
        second = whatoblock.handler(query())
    get.assert_called_once()
    assert first == {"error": "whatoblock API 401"}
    assert second == {"error": "whatoblock API 401 (answer to an earlier lookup with this key, no request sent)"}


@pytest.mark.parametrize(
    "changes",
    [
        {"reasons": [1, 2]},
        {"reasons": "scanning"},
        {"reasons": {"c2_server": True}},
        {"earlier_reasons": [None]},
        {"valid_until": 1767225600},
        {"evidence_url": ["https://example.org"]},
        {"tags": 5},
    ],
)
def test_malformed_answer_is_an_error(changes):
    with patch.object(whatoblock.requests, "get", return_value=recorded("malicious-c2-server.json", **changes)):
        assert whatoblock.handler(query(taxonomy_tags="true")) == {"error": "whatoblock API sent a malformed answer"}


def test_answer_without_ip_uses_the_queried_address():
    record = json.loads((FIXTURES / "malicious-c2-server.json").read_text())["body"]
    del record["ip"]
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, json.dumps(record).encode())):
        result = whatoblock.handler(query(value="192.0.2.10|443", attribute_type="ip-dst|port"))
    assert rows_of(result, "text")[0]["values"][0].startswith("192.0.2.10 malicious: ")
    assert rows_of(result, "link")[0]["comment"] == "whatoblock evidence for 192.0.2.10"
    assert address_row(result)["values"] == ["192.0.2.10|443"]


def test_odd_behaviour_tags_are_skipped():
    tags = ["login_bruteforce", {"name": ["login_bruteforce"]}, {"name": None}, {"name": "login_bruteforce"}]
    with patch.object(whatoblock.requests, "get", return_value=recorded("malicious-c2-server.json", tags=tags)):
        result = whatoblock.handler(query(taxonomy_tags="true"))
    assert 'rsit:intrusion-attempts="brute-force"' in address_row(result)["tags"]


@pytest.mark.parametrize("url", ["javascript:alert(1)", "http://whatoblock.com/tcp-udp-scanner/ip?q=192.0.2.10", ""])
def test_evidence_url_must_be_https(url):
    with patch.object(whatoblock.requests, "get", return_value=recorded("malicious-c2-server.json", evidence_url=url)):
        result = whatoblock.handler(query())
    assert rows_of(result, "link") == []
    assert len(rows_of(result, "text")) == 1


def test_text_attribute_holds_no_valid_until():
    # A later answer with the same verdict and reasons gives the same text value, which MISP skips as a duplicate.
    first, _, _ = run("malicious-c2-server.json")
    later = recorded("malicious-c2-server.json", valid_until="2027-02-01T00:00:00Z")
    with patch.object(whatoblock.requests, "get", return_value=later):
        second = whatoblock.handler(query())
    [first_text], [second_text] = rows_of(first, "text"), rows_of(second, "text")
    assert first_text["values"] == second_text["values"]
    assert "2027" not in first_text["values"][0]
    assert second_text["comment"] == "whatoblock IP Intelligence, valid until 2027-02-01T00:00:00Z"
    [known] = rows_of(run("known-service-allowlisted.json", value="192.0.2.53")[0], "text")
    assert known["comment"] == "whatoblock IP Intelligence"


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirect_is_not_followed(status):
    sent = []

    def send(adapter, request, **kwargs):
        sent.append((request.url, request.headers.get("X-API-Key")))
        response = make_response(status, b"", {"Location": "https://elsewhere.example/v1/ip/192.0.2.10"})
        response.request, response.url = request, request.url
        return response

    # Patches the transport, so requests runs its own redirect handling.
    with patch.object(requests.adapters.HTTPAdapter, "send", autospec=True, side_effect=send):
        result = whatoblock.handler(query())
    assert result == {"error": f"whatoblock API {status}: redirect not followed"}
    assert sent == [("https://api.whatoblock.com/v1/ip/192.0.2.10", KEY)]


def test_large_answer_is_refused():
    big = json.dumps({"verdict": "not_seen", "padding": "x" * whatoblock.MAX_RESPONSE_BYTES}).encode()
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, big)):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent an answer larger than 1 MiB"}
    announced = make_response(200, b"{}", {"Content-Length": str(whatoblock.MAX_RESPONSE_BYTES + 1)})
    with patch.object(whatoblock.requests, "get", return_value=announced):
        assert whatoblock.handler(query()) == {"error": "whatoblock API sent an answer larger than 1 MiB"}


def test_answer_just_under_the_cap_is_read():
    body = recorded("not-seen.json").raw.read()
    padded = body[:-1] + b"," + b'"padding": "' + b"x" * (whatoblock.MAX_RESPONSE_BYTES - len(body) - 16) + b'"}'
    assert len(padded) <= whatoblock.MAX_RESPONSE_BYTES
    with patch.object(whatoblock.requests, "get", return_value=make_response(200, padded)):
        result = whatoblock.handler(query(value="203.0.113.129"))
    assert address_row(result)["tags"] == ['whatoblock:verdict="not_seen"']


def test_module_answers_in_time_whatever_the_network_does():
    # A request that hangs past its own timeouts, such as a slow name lookup: the module still answers before MISP's
    # timeout, here 2 seconds less the 1 second margin.
    release = threading.Event()

    def hang(*args, **kwargs):
        release.wait(10)
        return recorded("malicious-c2-server.json")

    with patch.object(whatoblock.requests, "get", side_effect=hang):
        started = time.monotonic()
        result = whatoblock.handler(query(timeout=2))
        took = time.monotonic() - started
        release.set()
    assert result == {"error": "whatoblock API did not answer in time"}
    assert 0.9 < took < 1.5


def test_slow_body_stops_at_the_deadline():
    class Trickle(io.RawIOBase):
        def readinto(self, buffer):
            time.sleep(0.2)
            buffer[0:1] = b" "
            return 1

    response = make_response(200, b"")
    response.raw = Trickle()
    started = time.monotonic()
    with patch.object(whatoblock.requests, "get", return_value=response):
        result = whatoblock.handler(query(timeout=2))
    assert result == {"error": "whatoblock API did not answer in time"}
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize(
    "request_body,message",
    [
        ({"ip-src": "203.0.113.4", "config": {}}, "The whatoblock API key is missing"),
        ({"ip-src": "203.0.113.4", "config": {"api_key": "  "}}, "The whatoblock API key is missing"),
        ({"domain": "example.com", "config": {"api_key": KEY}}, "Send an ip-src"),
        ({"ip-src": "1.2.3.999", "config": {"api_key": KEY}}, "Not an IP address: 1.2.3.999"),
        ({"ip-dst": "fe80::1%eth0", "config": {"api_key": KEY}}, "Not an IP address"),
        ({"ip-src|port": "not-an-ip|80", "config": {"api_key": KEY}}, "Not an IP address: not-an-ip"),
        ({"ip-src": "192.0.2.0/24", "config": {"api_key": KEY}}, "Ranges are not looked up: 192.0.2.0/24"),
    ],
)
def test_bad_input_makes_no_request(request_body, message):
    with patch.object(whatoblock.requests, "get") as get:
        result = whatoblock.handler(json.dumps(request_body))
    get.assert_not_called()
    assert result["error"].startswith(message)


@pytest.mark.parametrize(
    "fixture,hold",
    [("error-unauthorized.json", 300), ("error-quota-exhausted.json", 900), ("error-rate-limited.json", 0)],
)
def test_refused_key_is_not_sent_again(fixture, hold):
    # Repeated refused keys can block the client address; an Enrich event job asks once per attribute.
    first, get, _ = run(fixture, fixture)
    with patch.object(whatoblock.requests, "get", side_effect=[recorded("not-seen.json")]) as again:
        second = whatoblock.handler(query(value="203.0.113.129"))
    if not hold:
        assert get.call_count == 2 and again.call_count == 1 and "results" in second
        return
    assert get.call_count == 1
    again.assert_not_called()
    assert second == {"error": first["error"] + " (answer to an earlier lookup with this key, no request sent)"}
    [(until, _)] = whatoblock.held_keys.values()
    assert until - time.monotonic() == pytest.approx(hold, abs=2)
    # Another key is sent at once, and the hold ends.
    with patch.object(whatoblock.requests, "get", return_value=recorded("not-seen.json")) as other:
        request = json.loads(query(value="203.0.113.129"))
        request["config"]["api_key"] = "test-key-1111"
        assert "results" in whatoblock.handler(json.dumps(request))
    other.assert_called_once()
    for digest in whatoblock.held_keys:
        whatoblock.held_keys[digest] = (time.monotonic() - 1, "")
    with patch.object(whatoblock.requests, "get", return_value=recorded("not-seen.json")) as later:
        assert "results" in whatoblock.handler(query(value="203.0.113.129"))
    later.assert_called_once()
