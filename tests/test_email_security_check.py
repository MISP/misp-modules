import json
from unittest.mock import patch

import dns.rdata
import dns.resolver

from misp_modules.modules.expansion import email_security_check as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def _run(records):
    """`records` maps a queried name to the TXT record it returns, in zone file format."""

    def resolve(name, rdtype):
        if name not in records:
            raise dns.resolver.NXDOMAIN
        return [dns.rdata.from_text("IN", rdtype, records[name])]

    query = json.dumps({"attribute": {"type": "domain", "value": "example.com", "uuid": UUID}})
    with patch.object(module.resolver, "resolve", side_effect=resolve):
        result = module.handler(query)
    return [a["value"] for obj in result["results"]["Object"] for a in obj["Attribute"]]


def test_single_string_record():
    values = _run({"example.com": '"v=spf1 ip4:192.0.2.0/24 -all"'})
    assert "SPF: v=spf1 ip4:192.0.2.0/24 -all" in values
    assert "Email Security Score: 1/5" in values


def test_record_split_into_several_strings():
    values = _run({
        "example.com": '"v=spf1 ip4:192.0.2.0/24 ip4:198.51." "100.0/24 -all"',
        "_dmarc.example.com": '"v=DMARC1; p=rej" "ect; rua=mailto:dmarc@example.com"',
    })
    assert "SPF: v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.0/24 -all" in values
    assert "DMARC: reject — v=DMARC1; p=reject; rua=mailto:dmarc@example.com" in values
    assert "Email Security Score: 3/5" in values
