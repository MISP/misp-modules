import pytest

from misp_modules.modules.expansion import ksc_host as module
from tests.ksc_helpers import END, TIME, check, fields, group, query, typed


@pytest.mark.parametrize(
    "kind,value", [("hostname", "pc.example.org"), ("hostname", "PC"), ("ip-src", "192.0.2.1"), ("ip-dst", "192.0.2.1")]
)
def test_host(kind, value):
    row = {
        "KLHST_WKS_DN": "Endpoint",
        "KLHST_WKS_WINHOSTNAME": "pc",
        "KLHST_WKS_FQDN": "PC.example.org",
        "KLHST_WKS_HOSTNAME": "id",
        "KLHST_WKS_IP_LONG": typed("long", 16908480),
        "KLHST_WKS_LAST_VISIBLE": typed("datetime", TIME),
        "KLHST_WKS_CEDR_LAST_SEEN": typed("datetime", END),
    }
    with group(row) as post:
        (device,) = module.handler(query(kind, value))["results"]["Object"]
    call = post.call_args_list[1]
    assert call.args[0].endswith("HostGroup.FindHosts")
    if kind == "hostname":
        assert f'(KLHST_WKS_WINHOSTNAME="{value}")' in call.kwargs["json"]["wstrFilter"]
    else:
        assert call.kwargs["json"]["wstrFilter"] == "(KLHST_WKS_IP_LONG=16908480)"
    assert fields(device)["ip-address"] == "192.0.2.1" and fields(device)["alias"] == "id"
    check(device, last=END)


def test_wrong_host():
    with group({"KLHST_WKS_FQDN": "other.example.org"}):
        assert module.handler(query("hostname", "pc.example.org"))["results"]["Object"][0]["name"] == "annotation"
    with group() as post:
        assert "error" in module.handler(query("ip-src", "2001:db8::1"))
        post.assert_not_called()
