import json
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import eupi


@pytest.mark.parametrize(
    "request_config",
    [
        {},
        {"config": None},
        {"config": {}},
        {"config": {"apikey": "key"}},
        {"config": {"url": "https://eupi.example"}},
        {"config": {"apikey": "", "url": ""}},
    ],
)
def test_missing_settings(request_config):
    with patch.object(eupi, "PyEUPI") as client:
        result = eupi.handler(json.dumps({"module": "eupi", "domain": "example.com", **request_config}))
    assert result == {"error": "EUPI authentication is missing"}
    client.assert_not_called()


def test_lookup_with_settings():
    config = {"apikey": "key", "url": "https://eupi.example"}
    with patch.object(eupi, "PyEUPI") as client:
        client.return_value.lookup.return_value = {"results": [{"tag_label": "phishing"}]}
        result = eupi.handler(json.dumps({"module": "eupi", "domain": "example.com", "config": config}))
    client.assert_called_once_with("key", "https://eupi.example")
    assert result == {"results": [{"types": ["freetext"], "values": "Phishing"}]}
