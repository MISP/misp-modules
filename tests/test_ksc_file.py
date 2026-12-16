from base64 import b64encode

import pytest

from misp_modules.modules.expansion import ksc_file as module
from tests.ksc_helpers import MD5, SHA256, TIME, UTC, check, fields, query, typed, view


@pytest.mark.parametrize(
    "kind,value,condition",
    [
        ("md5", MD5.upper(), f"(FILE_HASH_MD5=0x{MD5})"),
        ("sha256", SHA256, f"(FILE_HASH_SHA256=0x{SHA256})"),
        ("filename", "sample.exe", '(FILE_NONEMPTY_NAME="sample.exe")'),
    ],
)
def test_file(kind, value, condition):
    row = {
        "FILE_NONEMPTY_NAME": "Sample.exe",
        "FILE_HASH_MD5": typed("binary", b64encode(bytes.fromhex(MD5)).decode()),
        "FILE_HASH_SHA256": typed("binary", b64encode(bytes.fromhex(SHA256)).decode()),
        "FIRST_APPEAR": typed("datetime", TIME),
        "PRODUCT_NAME": "Example",
        "PRODUCT_VERSIONRAW": "2.1",
        "ORGANIZATION_NAME": "Publisher",
    }
    with view(row) as post:
        software, file = module.handler(query(kind, value))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrViewName"] == "ACExeFilesSrvViewName" and params["wstrFilter"] == condition
    assert fields(file) == {"filename": "Sample.exe", "md5": MD5, "sha256": SHA256}
    assert fields(software)["vendor"] == "Publisher"
    assert file["ObjectReference"][0]["referenced_uuid"] == software["uuid"]
    check(file, UTC)
    check(software, UTC)


def test_wrong_file():
    with view({"FILE_NONEMPTY_NAME": "sample2.exe"}):
        assert module.handler(query("filename", "sample.exe"))["results"]["Object"][0]["name"] == "annotation"
