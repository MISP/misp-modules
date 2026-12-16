import pytest

from misp_modules.modules.expansion import symantec_protection as module
from tests.symantec_helpers import SHA256, START, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,path",
    [("sha256", SHA256, "file"), ("domain", "example.org", "network"), ("vulnerability", "CVE-2017-0038", "cve")],
)
def test_protection(kind, value, path):
    data = {
        path: value,
        "state": [
            {"technology": "Antivirus", "threatName": "Example.A", "firstDefsetVersion": "20250312.001"},
            {"technology": "Intrusion Prevention System", "threatName": "Example.B", "firstSeen": "2024-05-22"},
        ],
    }
    with api(data) as request:
        first, second = module.handler(query(kind, value))["results"]["Object"]
    assert request.call_args.args[1].endswith(f"/v1/threat-intel/protection/{path}/{value}")
    assert first["name"] == "av-signature"
    assert fields(first) == {
        "software": "Symantec Antivirus",
        "signature": "Example.A",
        "text": "First definition set version: 20250312.001",
    }
    assert fields(second)["signature"] == "Example.B"
    check(first)
    check(second, START)


def test_cbx_and_partial_record():
    with api(
        {
            "file": SHA256,
            "state": [{"threat_name": "Example", "first_defset_version": "123"}, {"technology": "Antivirus"}],
        }
    ) as request:
        signature, note = module.handler(query(region="cbx-us"))["results"]["Object"]
    assert request.call_args.args[1].endswith(f"/common/threat-intel/v1/protection/file/{SHA256}")
    assert fields(signature)["text"].endswith("123")
    assert note["name"] == "annotation"
    check(note)


def test_no_coverage_and_invalid_cve():
    with api({"file": SHA256}) as request:
        (note,) = module.handler(query())["results"]["Object"]
        assert "error" in module.handler(query("vulnerability", "other"))
    assert request.call_count == 1
    assert note["name"] == "annotation"
    check(note)
