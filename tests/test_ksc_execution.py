from base64 import b64encode

from misp_modules.modules.expansion import ksc_execution as module
from tests.ksc_helpers import END, MD5, TIME, UTC, check, fields, query, typed, view


def test_execution_by_hash():
    row = {
        "FILE_HASH_MD5": typed("binary", b64encode(bytes.fromhex(MD5)).decode()),
        "FILE_PATH": "/tmp/test",
        "HOST_DISPLAY_NAME": "PC",
        "FIRST_START_TIME": typed("datetime", TIME),
        "LAST_START_TIME": typed("datetime", END),
        "LAUNCH_COUNT": 2,
    }
    with view(row) as post:
        device, file = module.handler(query("md5", MD5))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrViewName"] == "ACHostExeFilesSrvViewName"
    assert params["wstrFilter"] == f"(FILE_HASH_MD5=0x{MD5})"
    assert fields(device)["name"] == "PC" and fields(file)["fullpath"] == "/tmp/test"
    assert fields(file)["text"].endswith("2")
    assert file["ObjectReference"][0]["referenced_uuid"] == device["uuid"]
    check(file, UTC, END)
    check(device, UTC, END)


def test_distinct_instances():
    row = {"FILE_NONEMPTY_NAME": "app.exe", "HST_FIRST_APPEAR": typed("datetime", TIME)}
    with view(row, dict(row, LAST_START_TIME=typed("datetime", END))):
        first, second = module.handler(query("filename", "app.exe"))["results"]["Object"]
    check(first)
    check(second, last=END)
