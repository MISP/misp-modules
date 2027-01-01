import json
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import cpe, hashlookup, ipasn

UUID = "ea89a33b-4ab7-4515-9f02-922a0bee333d"
NO_CONFIG = [{}, {"config": None}, {"config": {}}]


def _query(attribute_type, value, fields):
    return json.dumps({"attribute": {"type": attribute_type, "value": value, "uuid": UUID}, **fields})


@pytest.mark.parametrize("fields", NO_CONFIG)
def test_cpe_uses_the_default_url_and_limit(fields):
    with patch.object(cpe.requests, "post") as post:
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"data": []}
        result = cpe.handler(_query("cpe", "cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*", fields))
    assert result == {"error": "No related vulnerability for this CPE."}
    assert post.call_args.args[0] == cpe.cveapi_url
    assert post.call_args.kwargs["json"]["limit"] == cpe.DEFAULT_LIMIT


@pytest.mark.parametrize("fields", NO_CONFIG)
def test_hashlookup_uses_the_default_url(fields):
    with patch.object(hashlookup.requests, "get") as get:
        get.return_value.status_code = 404
        result = hashlookup.handler(_query("md5", "8ED4B4ED952526D89899E723F3488DE4", fields))
    assert result == {"error": "Non existing hash"}
    assert get.call_args.args[0].startswith(hashlookup.hashlookup_url)


@pytest.mark.parametrize("fields", NO_CONFIG)
def test_ipasn_uses_the_default_url(fields):
    with patch.object(ipasn, "IPASNHistory") as client:
        client.return_value.query.return_value = {}
        result = ipasn.handler(_query("ip-src", "149.13.33.14", fields))
    assert result == {"error": "Unable to find the history of this IP"}
    client.assert_called_once_with(root_url="https://ipasnhistory.circl.lu/")
