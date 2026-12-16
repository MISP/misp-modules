from misp_modules.modules.expansion import ksc_quarantine as module
from tests.ksc_helpers import END, TIME, UTC, check, fields, query, typed, view


def test_quarantine():
    row = {
        "nId": 7,
        "szFileTitle": "Demo.exe",
        "strHostDisplayName": "PC",
        "VirusName": "Test.Signature",
        "QBObjSize": 0,
        "QBStoreTime": typed("datetime", TIME),
        "QBLastCheckBaseDate": typed("datetime", END),
    }
    with view(row) as post:
        signature, device, file = module.handler(query("filename", "demo.exe"))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrViewName"] == "Quarantine" and params["wstrFilter"] == '(szFileTitle="demo.exe")'
    assert fields(signature)["signature"] == "Test.Signature"
    assert fields(device)["name"] == "PC" and str(fields(file)["size-in-bytes"]) == "0"
    assert {signature["uuid"], device["uuid"]} <= {r["referenced_uuid"] for r in file["ObjectReference"]}
    for obj in (signature, device, file):
        check(obj, UTC, UTC)


def test_quarantine_id():
    with view({"nId": 11, "szFileTitle": "Example", "QBLastCheckBaseDate": typed("datetime", END)}) as post:
        (file,) = module.handler(query("counter", "11"))["results"]["Object"]
    assert post.call_args_list[1].kwargs["json"]["wstrFilter"] == "(nId=11)"
    check(file)
