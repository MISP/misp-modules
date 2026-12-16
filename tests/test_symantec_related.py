import pytest

from misp_modules.modules.expansion import symantec_related as module
from tests.symantec_helpers import SHA256, START, api, check, fields, query


def test_ses_network_indicators():
    data = {
        "file": SHA256,
        "related": [
            {
                "iocType": "network",
                "iocValues": ["Example.org", "192.0.2.1", "https://example.org/a"],
                "relation": "byThreatActor",
            },
            {"iocType": "network", "iocValues": ["example.org"], "relation": "bySignature"},
            {"iocType": "file", "iocValues": ["B" * 64], "relation": "bySignature", "firstSeen": "2024-05-22"},
        ],
    }
    with api(data) as request:
        domain, ip, url, file = module.handler(query())["results"]["Object"]
    assert request.call_args.args[1].endswith(f"/v1/threat-intel/related/file/{SHA256}")
    assert fields(domain) == {"domain": "example.org"}
    assert "bySignature, byThreatActor" in domain["ObjectReference"][0]["comment"]
    assert fields(ip) == {"ip": "192.0.2.1"}
    assert fields(url) == {"url": "https://example.org/a"}
    assert fields(file) == {"sha256": "b" * 64}
    for obj in (domain, ip, url):
        check(obj)
    check(file, START)


def test_cbx_domain_only():
    data = {
        "network": "example.org",
        "related": [
            {"ioc_type": "IP", "ioc_values": ["2001:db8::1"], "relation": "byNetworkingTrait"},
            {"ioc_type": "Domain", "ioc_values": ["other.example.org"], "relation": "byThreatActor"},
        ],
    }
    with api(data) as request:
        ip, domain = module.handler(query("url", "https://example.org/private?x=5", region="cbx-us"))["results"][
            "Object"
        ]
    assert request.call_args.args[1].endswith("/common/threat-intel/v1/related/network/example.org")
    assert fields(ip) == {"ip": "2001:db8::1"}
    assert fields(domain) == {"domain": "other.example.org"}


@pytest.mark.parametrize("values", [["invalid"], "bad"])
def test_invalid_hash(values):
    with api({"file": SHA256, "related": [{"iocType": "File", "iocValues": values, "relation": "bySignature"}]}):
        assert "error" in module.handler(query())


def test_no_related_data():
    with api({"file": SHA256}):
        (note,) = module.handler(query())["results"]["Object"]
    assert note["name"] == "annotation"
    check(note)
