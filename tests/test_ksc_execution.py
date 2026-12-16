from base64 import b64encode

import pytest

from misp_modules.modules.expansion import ksc_execution as module
from tests.ksc_helpers import END, MD5, SHA256, TIME, UTC, check, fields, query, typed, view


def test_execution_by_hash():
    row = {
        "FILE_HASH_MD5": typed("binary", b64encode(bytes.fromhex(MD5)).decode()),
        "FILE_NONEMPTY_NAME": "original.exe",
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
    assert fields(file)["filename"] == "test"
    assert fields(file)["text"].endswith("2")
    assert file["ObjectReference"][0]["referenced_uuid"] == device["uuid"]
    check(file, UTC, END)
    check(device, UTC, END)


def test_distinct_instances():
    row = {"FILE_PATH": r"C:\Tools\app.exe", "HST_FIRST_APPEAR": typed("datetime", TIME)}
    with view(row, dict(row, LAST_START_TIME=typed("datetime", END))):
        first, second = module.handler(query("filename", "app.exe"))["results"]["Object"]
    check(first)
    check(second, last=END)


@pytest.mark.parametrize("path", [r"C:\Tools\Renamed.exe", r"\\server\share\Renamed.exe", "/opt/Renamed.exe"])
def test_renamed_instance(path):
    row = {"FILE_PATH": path, "FILE_NONEMPTY_NAME": "original.exe"}
    other = {"FILE_PATH": "/opt/not-renamed.exe", "FILE_NONEMPTY_NAME": "renamed.exe"}
    with view(row, other) as post:
        (file,) = module.handler(query("filename", "renamed.exe"))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert "FILE_PATH" in params["vecFieldsToReturn"]
    assert "FILE_NONEMPTY_NAME" not in params["wstrFilter"]
    assert r'(FILE_PATH="*\renamed.exe")' in params["wstrFilter"]
    assert '(FILE_PATH="*/renamed.exe")' in params["wstrFilter"]
    assert fields(file) == {"filename": "Renamed.exe", "fullpath": path}


def test_missing_path_does_not_substitute_version_info():
    row = {
        "FILE_NONEMPTY_NAME": "original.exe",
        "FILE_HASH_SHA256": typed("binary", b64encode(bytes.fromhex(SHA256)).decode()),
    }
    with view(row):
        (file,) = module.handler(query("sha256", SHA256))["results"]["Object"]
    assert fields(file) == {"sha256": SHA256}
    with view(row):
        (note,) = module.handler(query("filename", "original.exe"))["results"]["Object"]
    assert note["name"] == "annotation"


def test_path_is_not_a_filename():
    with view() as post:
        assert "error" in module.handler(query("filename", "/opt/app.exe"))
    assert all(not call.args[0].endswith("SrvView.ResetIterator") for call in post.call_args_list)
