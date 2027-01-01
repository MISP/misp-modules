import json
from unittest.mock import MagicMock, patch

import pytest

import misp_modules

# The module imports its parser from the lib directory as a top level module.
misp_modules.promote_lib_to_root()

from misp_modules.modules.expansion import joesandbox_query as module  # noqa: E402

PROCESS = r"C:\Users\user\Desktop\sample.exe"
BAD_IP, CLEAN_IP, PRIVATE_IP, LOCAL_IP = "203.0.113.5", "198.51.100.7", "192.168.2.1", "192.168.2.4"
BAD_MD5, CLEAN_MD5 = "a" * 32, "b" * 32


def entry(malicious, **fields):
    entry = {"@currentpath": PROCESS, "@targetid": "0", **{f"@{key}": value for key, value in fields.items()}}
    if malicious is not None:
        entry["@malicious"] = malicious
    return entry


def dropped(malicious, name, md5):
    return {**entry(malicious, file=name, process=PROCESS), "value": [{"@algo": "MD5", "$": md5}]}


def packet(destination, port):
    return {
        "timestamp": "Jan 1, 2027 10:00:00.123456 CET",
        "srcip": LOCAL_IP,
        "dstip": destination,
        "srcport": "49700",
        "dstport": port,
    }


def report():
    general = {"targetid": 0, "path": PROCESS, "name": "sample.exe", "cmdline": PROCESS, "pid": "42", "parentpid": "1"}
    call = {"path": r"C:\Users\user\AppData\Local\Temp\a.txt"}
    return {
        "generalinfo": {"target": {"sample": None, "url": "https://sample.example/"}},
        "behavior": {
            "system": {
                "processes": {
                    "process": [
                        {
                            "general": {**general, "date": "01/01/2027", "time": "10:00:00"},
                            "fileactivities": {"fileCreated": {"call": [call]}},
                        }
                    ]
                }
            },
            "network": {
                "tcp": {"packet": [packet(BAD_IP, "443"), packet(CLEAN_IP, "443")]},
                "udp": {"packet": [packet(PRIVATE_IP, "53")]},
            },
        },
        "domaininfo": {
            "domain": [
                entry("true", name="bad.example", ip=BAD_IP),
                entry("false", name="clean.example", ip=CLEAN_IP),
                entry("false", name="clean-unresolved.example", ip="unknown"),
            ]
        },
        "ipinfo": {"ip": [entry("true", ip=BAD_IP), entry("false", ip=CLEAN_IP), entry("false", ip=PRIVATE_IP)]},
        "urlinfo": {
            "url": [
                entry("true", name="https://bad.example/x"),
                entry("false", name="https://clean.example/"),
                entry(None, name="https://no-verdict.example/"),
            ]
        },
        "droppedinfo": {"hash": [dropped("true", "bad.dll", BAD_MD5), dropped("false", "clean.txt", CLEAN_MD5)]},
    }


def query(data, **config):
    joe = MagicMock()
    joe.submission_info.return_value = {"status": "finished", "most_relevant_analysis": {"webid": "1"}}
    joe.analysis_download.return_value = ("report.json", json.dumps({"analysis": data}))
    request = {
        "config": {"apikey": "key", **config},
        "attribute": {
            "type": "link",
            "value": "https://jbxcloud.joesecurity.org/submissions/1",
            "uuid": "32876e4a-916d-4935-9e51-7b69a76718f8",
        },
    }
    with patch.object(module.jbxapi, "JoeSandbox", return_value=joe):
        return module.handler(json.dumps(request))["results"]


def attributes(results, kind):
    return {attribute["value"] for attribute in results["Attribute"] if attribute["type"] == kind}


def object_values(results, name, relation):
    return {
        attribute["value"]
        for misp_object in results["Object"]
        if misp_object["name"] == name
        for attribute in misp_object["Attribute"]
        if attribute["object_relation"] == relation
    }


def test_malicious_only_is_a_setting():
    assert "malicious_only" in module.version()["config"]


@pytest.mark.parametrize("config", [{}, {"malicious_only": ""}, {"malicious_only": "false"}])
def test_everything_is_returned_by_default(config):
    results = query(report(), **config)

    assert attributes(results, "ip-dst") == {BAD_IP, CLEAN_IP, PRIVATE_IP}
    assert attributes(results, "domain") == {"clean-unresolved.example"}
    assert len(attributes(results, "url")) == 3
    assert object_values(results, "domain-ip", "domain") == {"bad.example", "clean.example"}
    assert object_values(results, "file", "md5") == {BAD_MD5, CLEAN_MD5}
    assert object_values(results, "network-connection", "ip-dst") == {BAD_IP, CLEAN_IP, PRIVATE_IP}


def test_malicious_only_leaves_out_clean_entries():
    results = query(report(), malicious_only="true")

    assert attributes(results, "ip-dst") == {BAD_IP}
    assert attributes(results, "domain") == set()
    assert attributes(results, "url") == {"https://bad.example/x"}
    assert object_values(results, "domain-ip", "domain") == {"bad.example"}
    assert object_values(results, "file", "md5") == {BAD_MD5}
    assert object_values(results, "network-connection", "ip-dst") == {BAD_IP}


def test_malicious_only_keeps_the_sample_and_its_activity():
    results = query(report(), malicious_only="true")

    assert object_values(results, "url", "url") == {"https://sample.example/"}
    assert object_values(results, "process", "name") == {"sample.exe"}
    assert attributes(results, "filename") == {r"C:\Users\user\AppData\Local\Temp\a.txt"}


def test_malicious_only_has_no_reference_to_missing_entries():
    results = query(report(), malicious_only="true")

    known = {item["uuid"] for item in results["Attribute"] + results["Object"]}
    references = [ref["referenced_uuid"] for obj in results["Object"] for ref in obj.get("ObjectReference", [])]
    assert references
    assert set(references) <= known


def test_malicious_only_without_network_information():
    data = report()
    data.update(domaininfo=None, ipinfo=None, urlinfo=None, droppedinfo=None)
    results = query(data, malicious_only="true")

    assert object_values(results, "network-connection", "ip-dst") == set()
    assert object_values(results, "process", "name") == {"sample.exe"}
