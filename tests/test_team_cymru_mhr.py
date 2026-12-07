import json
from unittest.mock import patch

import dns.resolver
import dns.rrset
import pytest

from misp_modules.modules.expansion import team_cymru_mhr as mhr

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def query(kind="sha256", value="A" * 64):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": UUID}})


@pytest.mark.parametrize(
    ("kind", "digest", "labels"),
    [
        ("md5", "A" * 32, "a" * 32),
        ("sha1", "A" * 32 + "B" * 8, "a" * 32 + "b" * 8),
        ("sha256", "A" * 32 + "B" * 32, "a" * 32 + "." + "b" * 32),
    ],
)
def test_lookup_uses_registry_dns_labels_and_preserves_provider_last_seen(kind, digest, labels):
    name = f"{labels}.{mhr.DNS_ZONE}"
    response = dns.rrset.from_text(name, 100, "IN", "TXT", '"1700000000 " "45"')
    with patch.object(mhr.dns.resolver, "resolve", return_value=response) as resolve:
        result = mhr.handler(query(kind, digest))["results"]
    resolve.assert_called_once_with(name, "TXT", search=False, lifetime=10)
    file, report = result["Object"]
    assert file["name"] == "file" and report["name"] == "annotation"
    assert all(o["last_seen"] == "2023-11-14T22:13:20+00:00" and "first_seen" not in o for o in (file, report))
    assert report["ObjectReference"][0]["referenced_uuid"] == file["uuid"]
    assert result["Attribute"][0]["uuid"] == UUID


def test_missing_record_preserves_source():
    with patch.object(mhr.dns.resolver, "resolve", side_effect=dns.resolver.NXDOMAIN):
        assert mhr.handler(query("md5", "a" * 32))["results"]["Object"] == []


def test_errors_and_invalid_input():
    with patch.object(mhr.dns.resolver, "resolve") as resolve:
        assert "Invalid" in mhr.handler(query("sha1", "x" * 40))["error"]
        resolve.assert_not_called()
        resolve.return_value = dns.rrset.from_text(mhr.DNS_ZONE, 100, "IN", "TXT", '"1700000000 110"')
        assert "invalid malware hash record" in mhr.handler(query())["error"]
        resolve.side_effect = dns.resolver.LifetimeTimeout()
        assert "DNS lookup failed" in mhr.handler(query())["error"]
