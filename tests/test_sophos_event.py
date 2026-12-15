from misp_modules.modules.expansion import sophos_event as module
from tests.sophos_helpers import TIME, api, check_window, fields, query


def test_event_time_and_process():
    row = {
        "rn": "rn:event/1",
        "eventType": "PROCESS",
        "eventTime": TIME,
        "summary": "Process start",
        "values": {"hostname": "pc", "image_path": "/bin/example", "unused": "private-value"},
        "additionalData": {"mitreAttackTechniques": [{"id": "T1001"}]},
    }
    with api({"data": {"events": [row]}}) as send:
        objects = module.handler(query("text", "rn:event/1"))["results"]["Object"]
    assert send.call_args.kwargs["json"]["variables"] == {"input": {"rns": ["rn:event/1"]}}
    process, pattern, report = objects
    assert fields(process)["image"] == "/bin/example"
    assert fields(pattern)["id"] == "T1001" and fields(report)["hostname"] == "pc"
    assert "private-value" not in str(objects)
    for obj in objects:
        check_window(obj)


def test_empty_and_mismatched_event():
    with api({"data": {"events": []}}):
        assert module.handler(query("text", "rn:1"))["results"]["Object"][0]["name"] == "annotation"
    with api({"data": {"events": [{"rn": "different"}]}}):
        assert "error" in module.handler(query("text", "rn:1"))
