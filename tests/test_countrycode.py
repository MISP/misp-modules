import json
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import countrycode

COUNTRIES = {
    "StatusMsg": "OK",
    "Results": {"FR": {"Name": "France", "CountryCodes": {"tld": "fr"}}},
}


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("example.fr", "France"),
        ("EXAMPLE.FR", "France"),
        ("example.fr.", "France"),
        ("example.com", "Commercial (Worldwide)"),
        ("EXAMPLE.COM", "Commercial (Worldwide)"),
        ("example.com.", "Commercial (Worldwide)"),
        ("example.zz", "Unknown"),
    ],
)
def test_country_of_a_domain(domain, expected):
    with patch.object(countrycode.requests, "get") as get:
        get.return_value.json.return_value = COUNTRIES
        result = countrycode.handler(json.dumps({"module": "countrycode", "domain": domain}))
    assert result["results"][0]["values"] == [expected]
