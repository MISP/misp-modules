import pytest

from misp_modules.modules.expansion import microsoft_graph_alert as module
from tests.graph_helpers import END, SOURCE, TIME, UTC, api, check_window, fields, query

ALERT = {
    "id": "da1_123",
    "title": "Review",
    "severity": "high",
    "description": "Example",
    "incidentId": "29",
    "firstActivityDateTime": TIME,
    "lastActivityDateTime": END,
    "productName": "Defender",
}


def evidence(kind, **kwargs):
    return {"@odata.type": "#microsoft.graph.security." + kind + "Evidence", "createdDateTime": TIME, **kwargs}


def test_defender_alert_and_evidence():
    row = dict(
        ALERT,
        evidence=[
            evidence(
                "device",
                hostName="host",
                deviceDnsName="host.example.org",
                firstSeenDateTime="2023-01-01T00:00:00Z",
                ipInterfaces=["192.0.2.1", "invalid"],
            ),
            evidence(
                "file",
                fileDetails={"fileName": "test.exe", "sha256": "a" * 64, "sha1": "invalid", "fileSize": 0},
                verdict="unknown",
            ),
            evidence("process", imageFile={"fileName": "test.exe"}, processId=123, processCreationDateTime=TIME),
            evidence("registryKey", registryHive="HKEY_LOCAL_MACHINE", registryKey="SOFTWARE"),
            evidence("user", userAccount={"userPrincipalName": "tester@example.org", "userSid": "S-1-0-0"}),
        ],
    )
    with api(row) as send:
        alert, device, file, process, key, user = module.handler(query("da1_123"))["results"]["Object"]
    assert send.call_count == 1 and send.call_args.args[1].endswith("/security/alerts_v2/da1_123")
    assert alert["name"] == "edr-report" and fields(alert)["id"] == "da1_123"
    assert "Incident: 29" in fields(alert)["comment"]
    assert {ref["referenced_uuid"] for ref in alert["ObjectReference"]} == {
        SOURCE,
        device["uuid"],
        file["uuid"],
        process["uuid"],
        key["uuid"],
        user["uuid"],
    }
    assert fields(device)["ip-address"] == "192.0.2.1"
    assert fields(file) == {"filename": "test.exe", "sha256": "a" * 64, "size-in-bytes": "0"}
    assert "unknown" in file["comment"] and fields(process)["pid"] == "123"
    assert fields(process)["creation-time"].startswith("2024-01-01")
    assert fields(key)["key"] == "SOFTWARE" and fields(user)["username"] == "tester@example.org"
    check_window(alert, UTC, END)
    check_window(device, "2023-01-01T00:00:00+00:00")
    for obj in (file, process, key, user):
        check_window(obj)


@pytest.mark.parametrize(
    "item,template,relation,value",
    [
        (evidence("ip", ipAddress="2001:0db8::1"), "ip-port", "ip", "2001:db8::1"),
        (
            evidence("dns", domainName="example.org", ipAddresses=[{"ipAddress": "192.0.2.1"}]),
            "domain-ip",
            "ip",
            "192.0.2.1",
        ),
        (evidence("url", url="https://example.org"), "url", "url", "https://example.org"),
        (evidence("mailbox", primaryAddress="test@example.org"), "user-account", "email", "test@example.org"),
        (
            evidence("analyzedMessage", subject="Test", p2Sender={"emailAddress": "test@example.org"}),
            "email",
            "from",
            "test@example.org",
        ),
        (evidence("registryValue", registryKey="Test", registryValueName="Name"), "registry-key", "name", "Name"),
    ],
)
def test_other_evidence(item, template, relation, value):
    with api(dict(ALERT, evidence=[dict(item, lastSeenDateTime=END)])):
        alert, obj = module.handler(query("da1_123"))["results"]["Object"]
    assert obj["name"] == template and fields(obj)[relation] == value
    check_window(obj, None, END)


def test_skips_unusable_evidence_and_excludes_management_dates():
    row = {
        "id": "abc",
        "createdDateTime": TIME,
        "lastUpdateDateTime": END,
        "evidence": [
            evidence("other"),
            evidence("dns", domainName="bad/name"),
            evidence("file"),
            evidence("ip", ipAddress="invalid"),
        ],
    }
    with api(row):
        (alert,) = module.handler(query())["results"]["Object"]
    assert "Mapped 0 of 4" in alert["comment"]
    check_window(alert)
