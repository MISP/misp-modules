import hashlib
import json

import pytest
import requests

from misp_modules.modules.expansion import nrd_lookup_table as module


def make_table(domain, built="2027-01-02 08:08 UTC"):
    """A file in the published format that lists one domain."""
    layer1 = {"seg": 16, "nseg": 1, "cells": 48}
    layer2 = {"seg": 16, "nseg": 1, "cells": 48}
    digest = module._siphash(domain.encode())
    body = bytearray(48 + 6)
    body[module._cells(layer1, digest)[0]] = ((digest ^ digest >> 29) * 0xBF58476D1CE4E5B9 & module._MASK) >> 56
    second = (digest ^ digest >> 31) * 0x94D049BB133111EB & module._MASK
    cell = module._cells(layer2, second)[0]
    body[48 + cell // 8] |= 1 << (cell % 8)
    return json.dumps({"built": built, "layer1": layer1, "layer2": layer2}).encode() + b"\n" + bytes(body)


class Server:
    """Stands in for requests.get and counts the table downloads."""

    def __init__(self, raw):
        self.raw, self.failure, self.checksum, self.downloads, self.urls = raw, None, None, 0, []

    def __call__(self, url, headers=None, timeout=None):
        self.urls.append(url)
        response = requests.Response()
        response.status_code, response.url = self.failure or 200, url
        if url.endswith(".json"):
            checksum = self.checksum or hashlib.sha256(self.raw).hexdigest()
            response._content = json.dumps({"sha256": checksum}).encode()
        else:
            self.downloads += 1
            response._content = self.raw
        return response


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: now[0])
    return now


@pytest.fixture
def server(monkeypatch, clock):
    server = Server(make_table("new-shop.com"))
    monkeypatch.setattr(module, "_tables", {})
    monkeypatch.setattr(module.requests, "get", server)
    return server


def lookup(attribute_type, value, **config):
    return module.handler(json.dumps({attribute_type: value, "config": config}))


def text(result):
    return result["results"][0]["values"][0]


@pytest.mark.parametrize(
    "attribute_type, value",
    [
        ("domain", "new-shop.com"),
        ("domain", "New-Shop.com."),
        ("hostname", "login.mail.new-shop.com"),
        ("url", "https://user@www.new-shop.com:8443/pay?a=1"),
        ("url", "new-shop.com/pay"),
        ("domain|ip", "new-shop.com|192.0.2.10"),
    ],
)
def test_newly_registered(server, attribute_type, value):
    assert (
        text(lookup(attribute_type, value))
        == "new-shop.com is newly registered (in the last 30 days). NRD Lookup Table, 2027-01-02 08:08 UTC"
    )


def test_not_listed(server):
    assert text(lookup("domain", "example.com")).startswith(
        "example.com is not in the list of domains registered in the last 30 days."
    )


@pytest.mark.parametrize(
    "value, expected",
    [
        ("www.example.co.uk", "example.co.uk"),
        ("shop.github.io", "github.io"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("co.uk", None),
        ("server.local", None),
        ("192.0.2.10", None),
    ],
)
def test_registered_domain(value, expected):
    assert module._registered_domain("hostname", value) == expected


def test_values_without_a_registered_domain_are_refused_without_a_download(server):
    for attribute_type, value in [("url", "http://192.0.2.10/"), ("url", "http://[2001:db8::1]/"), ("domain", "-ü-")]:
        assert lookup(attribute_type, value) == {"error": "The value has no registered domain to look up."}
    assert server.urls == []


def test_days_setting(server):
    assert "last 7 days" in text(lookup("domain", "new-shop.com", days="7"))
    assert server.urls[0].endswith("/NRDS-7d.json")
    assert lookup("domain", "new-shop.com", days="14") == {"error": "The days setting must be 7, 30 or 60."}


def test_the_table_is_downloaded_again_only_when_it_changed(server, clock):
    lookup("domain", "example.com")
    lookup("domain", "example.org")
    assert len(server.urls) == 2
    clock[0] += module.REFRESH_SECONDS
    lookup("domain", "example.com")
    assert server.downloads == 1
    server.raw = make_table("other-shop.com")
    clock[0] += module.REFRESH_SECONDS
    assert "is newly registered" in text(lookup("domain", "other-shop.com"))
    assert server.downloads == 2


@pytest.mark.parametrize("change", ["status", "checksum", "short", "no header"])
def test_the_copy_in_memory_stays_in_use_when_a_refresh_fails(server, clock, change):
    lookup("domain", "example.com")
    if change == "status":
        server.failure = 429
    elif change == "checksum":
        server.checksum = "0" * 64
    elif change == "short":
        server.raw = server.raw[:-1]
    else:
        server.raw = b"<html>"
    clock[0] += module.REFRESH_SECONDS
    assert "is newly registered" in text(lookup("domain", "new-shop.com"))
    requests_made = len(server.urls)
    lookup("domain", "new-shop.com")
    assert len(server.urls) == requests_made


def test_error_without_a_table(server, clock):
    server.failure = 503
    error = lookup("domain", "example.com")["error"]
    assert error.startswith("The NRD Lookup Table could not be downloaded: 503")
    server.failure = None
    clock[0] += module.RETRY_SECONDS
    assert "results" in lookup("domain", "example.com")


def test_missing_attribute(server):
    assert "error" in module.handler(json.dumps({"ip-src": "192.0.2.10"}))
