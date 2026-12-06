import base64
import json
from unittest.mock import Mock, patch

from misp_modules.modules.expansion import ipqs_fraud_and_risk_scoring as module

CONTENT = b"sample bytes"
SHA256 = "a" * 64


def test_attachment_is_submitted_under_its_filename():
    query = {
        "config": {"apikey": "test-key", "base_url": "https://ipqs.example/api/json"},
        "attribute": {
            "type": "attachment",
            "uuid": "ffea0594-355a-42fe-9b98-fad28fd248b3",
            "value": "sample.bin",
            "data": base64.b64encode(CONTENT).decode(),
        },
    }
    response = Mock()
    response.json.return_value = {"success": True, "status": "cached", "file_hash": SHA256}

    with patch.object(module.requests, "post", return_value=response) as post:
        result = module.handler(json.dumps(query))

    assert result == {"results": [{"types": "sha256", "values": SHA256}]}
    filename, stream = post.call_args.kwargs["files"]["file"]
    assert (filename, stream.read()) == ("sample.bin", CONTENT)
