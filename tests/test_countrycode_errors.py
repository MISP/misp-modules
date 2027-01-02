import json
from unittest.mock import patch

import pytest
import requests

from misp_modules.modules.expansion import countrycode


def lookup(domain, **response):
    with patch.object(countrycode.requests, "get") as get:
        get.configure_mock(**response)
        return countrycode.handler(json.dumps({"module": "countrycode", "domain": domain}))


@pytest.mark.parametrize(
    "response",
    [
        {"side_effect": requests.ConnectionError("down")},
        {"return_value.json.side_effect": ValueError("an HTML page")},
        {"return_value.json.return_value": {"StatusMsg": "ERROR"}},
        {"return_value.json.return_value": {}},
    ],
)
def test_failed_lookup_is_an_error(response):
    result = lookup("example.fr", **response)
    assert list(result) == ["error"]
    assert "geognos.com" in result["error"]


def test_common_domain_needs_no_lookup():
    result = lookup("example.com", side_effect=requests.ConnectionError("down"))
    assert result == {"results": [{"types": ["text"], "values": ["Commercial (Worldwide)"]}]}


@pytest.mark.parametrize("domain, country", [("example.fr", "France"), ("example.zz", "Unknown")])
def test_successful_lookup(domain, country):
    countries = {"StatusMsg": "OK", "Results": {"FR": {"Name": "France", "CountryCodes": {"tld": "fr"}}}}
    result = lookup(domain, **{"return_value.json.return_value": countries})
    assert result == {"results": [{"types": ["text"], "values": [country]}]}
