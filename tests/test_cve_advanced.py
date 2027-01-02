import json
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import cve_advanced

ATTRIBUTE = {"type": "vulnerability", "value": "CVE-2010-4444", "uuid": "ea89a33b-4ab7-4515-9f02-922a0bee333d"}


@pytest.mark.parametrize(
    "status_code, body, expected",
    [(200, None, "Non existing CVE"), (503, None, "API not accessible")],
)
@pytest.mark.parametrize("fields", [{"config": {}}, {"config": None}, {}])
def test_failed_lookup_returns_an_error_object(status_code, body, expected, fields):
    with patch.object(cve_advanced.requests, "get") as get:
        get.return_value.status_code = status_code
        get.return_value.json.return_value = body
        result = cve_advanced.handler(json.dumps({"attribute": ATTRIBUTE, **fields}))
    assert result == {"error": expected}
