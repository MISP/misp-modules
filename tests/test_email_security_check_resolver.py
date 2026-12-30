import json
from unittest.mock import patch

import dns.resolver

from misp_modules.modules.expansion import email_security_check as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def _nameservers_used(config):
    used = []

    def resolve(resolver, name, rdtype):
        used.append(list(resolver.nameservers))
        raise dns.resolver.NXDOMAIN

    attribute = {"type": "domain", "value": "example.com", "uuid": UUID}
    with patch.object(dns.resolver.Resolver, "resolve", autospec=True, side_effect=resolve):
        module.handler(json.dumps({"attribute": attribute, "config": config}))
    assert used
    assert all(nameservers == used[0] for nameservers in used)
    return used[0]


def test_custom_resolver_is_used_for_one_request_only():
    default = _nameservers_used({})
    assert _nameservers_used({"custom_resolver": "192.0.2.53"}) == ["192.0.2.53"]
    assert _nameservers_used({}) == default
