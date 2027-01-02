import base64
import json

import pytest

from misp_modules.modules.export_mod import nexthinkexport

DATA = [{"Attribute": [{"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}]}]


def test_period_is_used_in_the_query():
    result = nexthinkexport.handler(json.dumps({"data": DATA, "config": {"Period": "7d"}}))
    assert "(between now-7d now)" in base64.b64decode(result["data"]).decode()


@pytest.mark.parametrize("fields", [{}, {"config": None}, {"config": {}}, {"config": {"Period": None}}])
def test_missing_period_returns_error(fields):
    result = nexthinkexport.handler(json.dumps({"data": DATA, **fields}))
    assert "Period" in result["error"]
