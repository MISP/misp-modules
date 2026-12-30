import json
import socket
from unittest.mock import patch

import pytest

from misp_modules.modules.expansion import ssh_fingerprint as module

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def _query(ip):
    return json.dumps({"attribute": {"type": "ip-dst", "value": ip, "uuid": UUID}, "config": {}})


@pytest.mark.parametrize("ip", ["192.0.2.1", "2001:db8::1"])
def test_connects_to_ipv4_and_ipv6(ip):
    with patch.object(module.socket, "create_connection") as connect:
        connect.return_value.recv.side_effect = [b"SSH-2.0-OpenSSH_9.6\r\n", b""]
        result = module.handler(_query(ip))
    connect.assert_called_once_with((ip, 22), timeout=5.0)
    ssh = next(obj for obj in result["results"]["Object"] if obj["name"] == "passive-ssh")
    values = {a["object_relation"]: a["value"] for a in ssh["Attribute"]}
    assert values["host"] == ip
    assert values["banner"] == "SSH-2.0-OpenSSH_9.6"


def test_timeout_is_reported():
    with patch.object(module.socket, "create_connection", side_effect=socket.timeout):
        result = module.handler(_query("2001:db8::1"))
    assert "SSH error for 2001:db8::1: Connection timed out" in [a["value"] for a in result["results"]["Attribute"]]
