"""Offline checks for Carbon Black Cloud and on-premises EDR expansion modules."""

import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.lib import carbonblack as cb
from misp_modules.modules.expansion import carbonblack_cloud_alert as alert
from misp_modules.modules.expansion import carbonblack_cloud_device as device
from misp_modules.modules.expansion import carbonblack_cloud_observation as observation
from misp_modules.modules.expansion import carbonblack_cloud_process as process
from misp_modules.modules.expansion import carbonblack_edr_alert as edr_alert
from misp_modules.modules.expansion import carbonblack_edr_binary as binary
from misp_modules.modules.expansion import carbonblack_edr_process as edr_process
from misp_modules.modules.expansion import carbonblack_edr_sensor as sensor

CLOUD = "https://cloud.example.org"
EDR = "https://edr.example.org:8443"
CONFIG = {"org_key": "ABCD1234", "api_id": "key", "api_secret": "private"}
TOKEN = {"api_token": "private-edr"}
SOURCE = "cbd38024-e23b-4aad-87a9-3368192b20ac"
ID = "7f6fb032-7c32-4410-be1a-17889407d29f"
GUID = "ABCD1234-0002b226-00001615-00000000-1d6225bbba75e5e"
START = "2024-01-01T00:00:00+00:00"
END = "2024-01-02T00:00:00+00:00"
MD5 = "a" * 32
SHA256 = "b" * 64
PROCESS = {
    "process_guid": GUID,
    "process_name": r"C:\private\example.exe",
    "process_hash": [MD5, SHA256],
    "process_sha256": SHA256,
    "process_pid": [80],
    "parent_pid": 72,
    "parent_name": r"C:\private\parent.exe",
    "process_start_time": START,
    "device_timestamp": END,
    "process_username": ["private"],
    "process_cmdline": ["private"],
}
DEVICE = {
    "id": 13,
    "name": r"DOMAIN\Desktop",
    "last_internal_ip_address": "192.0.2.1",
    "last_external_ip_address": "192.0.2.2",
    "mac_address": "005056a560c7",
    "registered_time": START,
    "last_contact_time": END,
    "login_user_name": "private",
}
SENSOR = {
    "id": 13,
    "computer_name": "Desktop",
    "computer_dns_name": "desktop.example.org",
    "network_adapters": "192.0.2.1,005056a560c7|2001:db8::1,005056a560c8|",
    "cookie": "private",
    "registration_time": "2023-12-31 17:00:00-07:00",
    "last_checkin_time": END,
}


@pytest.fixture(autouse=True)
def api(monkeypatch):
    monkeypatch.setenv(cb.Cloud.environment, CLOUD)
    monkeypatch.setenv(cb.EDR.environment, EDR)
    with patch.object(cb.requests, "request") as request, patch.object(cb.time, "sleep"):
        yield request
        for call in request.call_args_list:
            method, url = call.args
            assert call.kwargs["allow_redirects"] is False
            assert call.kwargs["timeout"]
            if url.startswith(EDR + "/"):
                assert method == "GET"
                assert call.kwargs["headers"]["X-Auth-Token"] == "private-edr"
            else:
                assert url.startswith(CLOUD + "/")
                assert call.kwargs["headers"]["X-Auth-Token"] == "private/key"


def query(kind, value, config=CONFIG):
    return json.dumps({"attribute": {"type": kind, "value": value, "uuid": SOURCE}, "config": config})


def lookup(api, module, kind, value, *responses, first=None, last=None):
    api.side_effect = [Mock(status_code=200, json=Mock(return_value=row)) for row in responses]
    config = CONFIG if module.moduleconfig == cb.Cloud.config else TOKEN
    response = module.handler(query(kind, value, config))
    assert "private" not in str(response)
    assert response["results"]["Attribute"][0]["uuid"] == SOURCE
    objects = response["results"]["Object"]
    for obj in objects:
        assert obj["name"] in module.introspection()["objects"]
        assert obj["template_uuid"]
        assert SOURCE in links(obj)
        assert all(attr["to_ids"] is False for attr in obj["Attribute"])
        for item in (obj, *obj["Attribute"]):
            assert item.get("first_seen") == first
            assert item.get("last_seen") == last
    return {obj["name"]: obj for obj in objects}


def fields(obj):
    return {a["object_relation"]: a["value"] for a in obj["Attribute"]}


def links(obj):
    return {ref["referenced_uuid"]: ref["relationship_type"] for ref in obj["ObjectReference"]}


def test_cloud_alert(api):
    row = dict(PROCESS, id=ID, device_id=13, severity=8, workflow={"status": "OPEN"}, detection_timestamp=START)
    objs = lookup(api, alert, "uuid", ID, row, first=START, last=START)
    assert api.call_args.args == ("GET", f"{CLOUD}/api/alerts/v7/orgs/ABCD1234/alerts/{ID}")
    report = objs["edr-report"]
    assert fields(report)["endpoint-id"] == "13"
    assert fields(report)["comment"] == "Severity = 8, Status = OPEN"
    assert links(report)[objs["process"]["uuid"]] == "describes"
    assert links(objs["process"])[objs["file"]["uuid"]] == "executes"
    assert fields(objs["file"]) == {"md5": MD5, "sha256": SHA256, "filename": "example.exe"}


@pytest.mark.parametrize("kind,value", [("text", "13"), ("hostname", "DESKTOP"), ("ip-dst", "192.0.2.2")])
def test_cloud_device(api, kind, value):
    other = {"id": 14, "name": "desktop2", "last_internal_ip_address": "192.0.2.20"}
    response = DEVICE if kind == "text" else {"results": [other, DEVICE], "num_found": 2}
    result = lookup(api, device, kind, value, response, first=START, last=END)
    base = CLOUD + "/appservices/v6/orgs/ABCD1234/devices"
    if kind == "text":
        assert api.call_args.args == ("GET", base + "/13")
    else:
        assert api.call_args.args == ("POST", base + "/_search")
        assert api.call_args.kwargs["json"] == {"query": f'"{value.lower()}"', "start": 0, "rows": 100}
    assert fields(result["device"])["alias"] == "13"
    assert fields(result["device"])["MAC-address"] == "00:50:56:a5:60:c7"


def completed(*rows):
    return {"completed": 2, "contacted": 2, "results": list(rows), "num_found": len(rows)}


def test_process_job_waits_for_completion(api):
    partial = dict(completed({"process_guid": "wrong"}), completed=1)
    result = lookup(api, process, "text", GUID, {"job_id": ID}, partial, completed(PROCESS), first=START, last=END)
    path = CLOUD + "/api/investigate/v2/orgs/ABCD1234/processes/detail_jobs"
    post, poll, again = api.call_args_list
    assert post.args == ("POST", path)
    assert post.kwargs["json"] == {"process_guids": [GUID], "limited": False}
    assert poll.args == again.args == ("GET", f"{path}/{ID}/results")
    proc = fields(result["process"])
    assert proc["guid"] == GUID and proc["pid"] == "80" and proc["parent-process-name"] == "parent.exe"


@pytest.mark.parametrize("kind,digest", [("md5", MD5), ("sha256", SHA256)])
def test_observation_by_hash(api, kind, digest):
    row = dict(PROCESS, observation_id="obs1", observation_type="CONTEXTUAL_ACTIVITY")
    result = lookup(api, observation, kind, digest.upper(), {"job_id": ID}, completed(row), first=END, last=END)
    post, poll = api.call_args_list
    assert post.args == ("POST", CLOUD + "/api/investigate/v2/orgs/ABCD1234/observations/detail_jobs")
    assert post.kwargs["json"] == {"process_hash": digest}
    assert fields(result["edr-report"])["id"] == "obs1"
    assert fields(result["file"])[kind] == digest


def test_edr_alert(api):
    row = {"unique_id": ID, "md5": MD5, "process_name": "example.exe", "status": "Unresolved", "created_time": START}
    result = lookup(api, edr_alert, "uuid", ID, {"total_results": 1, "results": [row]}, first=START, last=START)
    assert api.call_args.args == ("GET", EDR + "/api/v2/alert")
    assert api.call_args.kwargs["params"] == {"q": f'unique_id:"{ID}"', "rows": 1}
    assert fields(result["edr-report"])["id"] == ID
    assert fields(result["file"])["md5"] == MD5


@pytest.mark.parametrize("kind,value", [("text", "13"), ("hostname", "desktop.example.org"), ("ip-src", "2001:db8::1")])
def test_sensor(api, kind, value):
    response = SENSOR if kind == "text" else [{"id": 14, "computer_name": "desktop.example.org2"}, SENSOR]
    result = lookup(api, sensor, kind, value, response, first=START, last=END)
    if kind == "text":
        assert api.call_args.args == ("GET", EDR + "/api/v1/sensor/13")
    else:
        assert api.call_args.args == ("GET", EDR + "/api/v1/sensor")
        assert api.call_args.kwargs["params"] == {"hostname" if kind == "hostname" else "ip": value}
    obj = result["device"]
    assert fields(obj)["alias"] == "13"
    assert [a["value"] for a in obj["Attribute"] if a["object_relation"] == "ip-address"] == [
        "192.0.2.1",
        "2001:db8::1",
    ]


@pytest.mark.parametrize("kind,value", [("text", "2032659773721368929"), ("uuid", ID)])
def test_edr_process(api, kind, value):
    row = {"id": value, "process_name": "example.exe", "process_md5": MD5, "start": START, "cmdline": "private"}
    result = lookup(api, edr_process, kind, value, {"process": row} if kind == "uuid" else row, first=START)
    assert api.call_args.args == ("GET", EDR + f"/api/v2/process/{value}/0")
    assert fields(result["process"])["guid"] == value
    assert fields(result["file"])["md5"] == MD5


@pytest.mark.parametrize("hostname", ["DESKTOP", "DeskTop"])
def test_sensor_preserves_hostname_case_and_filters_substrings(api, hostname):
    rows = [dict(SENSOR, computer_name=hostname), dict(SENSOR, id=14, computer_name=hostname + "2")]
    api.return_value = Mock(status_code=200, json=Mock(return_value=rows))
    response = sensor.handler(query("hostname", hostname, TOKEN))
    assert api.call_args.kwargs["params"] == {"hostname": hostname}
    (device_obj,) = response["results"]["Object"]
    assert fields(device_obj)["alias"] == "13"


def test_binary_summary_only(api):
    row = {"md5": MD5.upper(), "observed_filename": [r"C:\private\file.dll"], "orig_mod_len": 11}
    result = lookup(api, binary, "md5", MD5, row)
    api.assert_called_once()
    assert api.call_args.args == ("GET", f"{EDR}/api/v1/binary/{MD5.upper()}/summary")
    assert fields(result["file"]) == {"md5": MD5, "filename": "file.dll", "size-in-bytes": "11"}


@pytest.mark.parametrize("origin", ["", "http://example.org", "https://user@example.org", "https://example.org/path"])
def test_origin_only_from_service_environment(api, monkeypatch, origin):
    monkeypatch.setenv(cb.Cloud.environment, origin)
    assert "error" in alert.handler(query("uuid", ID, dict(CONFIG, url=CLOUD)))
    api.assert_not_called()


@pytest.mark.parametrize(
    "module,kind,value,config",
    [
        (alert, "uuid", ID, TOKEN),
        (binary, "md5", MD5, CONFIG),
        (alert, "text", "../other", CONFIG),
        (alert, "uuid", ID, dict(CONFIG, org_key="../other")),
        (alert, "uuid", ID, dict(CONFIG, api_id="a\nb")),
        (process, "text", GUID.replace("ABCD", "OTHER"), CONFIG),
        (device, "hostname", 'a" OR *', CONFIG),
        (observation, "sha256", MD5, CONFIG),
        (sensor, "ip-src", "192.0.2.1/24", TOKEN),
        (edr_process, "text", "abc", TOKEN),
    ],
)
def test_reject_invalid_lookups(api, module, kind, value, config):
    assert module.handler() is False
    assert "error" in module.handler(query(kind, value, config))
    api.assert_not_called()


@pytest.mark.parametrize(
    "module,kind,value,config,responses",
    [
        (device, "hostname", "example", CONFIG, [{"results": [], "num_found": 101}]),
        (alert, "uuid", ID, CONFIG, [{"id": ID, "org_key": "OTHER"}]),
        (edr_alert, "uuid", ID, TOKEN, [{"results": [], "total_results": 0, "incomplete_results": True}]),
        (binary, "md5", MD5, TOKEN, [{"md5": "f" * 32}]),
        (sensor, "text", "12", TOKEN, [SENSOR]),
        (process, "text", GUID, CONFIG, [{"job_id": "../other"}]),
        (process, "text", GUID, CONFIG, [{"job_id": ID}, completed(dict(PROCESS, process_guid="different"))]),
        (
            observation,
            "md5",
            MD5,
            CONFIG,
            [{"job_id": ID}, completed({"observation_id": ID, "process_hash": [SHA256]})],
        ),
    ],
)
def test_reject_unexpected_or_partial_results(api, module, kind, value, config, responses):
    api.side_effect = [Mock(status_code=200, json=Mock(return_value=row)) for row in responses]
    assert "error" in module.handler(query(kind, value, config))


def test_bounded_polling(api):
    pending = dict(completed(PROCESS), completed=1)
    api.side_effect = [Mock(status_code=200, json=Mock(return_value=row)) for row in [{"job_id": ID}] + [pending] * 6]
    assert "still running" in process.handler(query("text", GUID))["error"]
    assert api.call_count == 7


def test_no_matches(api):
    result = lookup(api, process, "text", GUID, {"job_id": ID}, completed())
    assert links(result["annotation"])[SOURCE] == "describes"


@pytest.mark.parametrize("failure", [302, 401, 429, 500, requests.Timeout("private"), ValueError("private")])
def test_safe_errors(api, failure):
    if isinstance(failure, int):
        api.return_value = Mock(status_code=failure, text="private")
    else:
        api.side_effect = failure
    response = alert.handler(query("uuid", ID))
    assert "error" in response and "private" not in str(response)
    api.assert_called_once()


def test_wait_for_initial_shards(api):
    starting = {"completed": 0, "contacted": 0, "num_found": 0, "results": []}
    result = lookup(api, process, "text", GUID, {"job_id": ID}, starting, completed(PROCESS), first=START, last=END)
    assert fields(result["process"])["guid"] == GUID


def test_no_data_available(api):
    empty = {"message": "No data available", "completed": 0, "contacted": 0, "num_found": 0, "results": []}
    result = lookup(api, process, "text", GUID, empty)
    assert "annotation" in result
    api.assert_called_once()
