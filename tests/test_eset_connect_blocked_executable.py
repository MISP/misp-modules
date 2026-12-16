from misp_modules.modules.expansion import eset_connect_blocked_executable as module
from tests.eset_connect_helpers import ID, TIME, UTC, api, check, fields, query


def test_blocked():
    row = {
        "uuid": ID,
        "displayName": "sample.exe",
        "hash": {"md5": "1" * 32, "sha256": "a" * 64},
        "liveGridFindings": {"firstOccurTime": TIME},
    }
    with api({"executable": row}) as send:
        (file,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args == ("GET", f"https://eu.application-control.eset.systems/v1/blocked-executables/{ID}")
    assert fields(file)["state"] == "blocked" and fields(file)["md5"] == "1" * 32
    check(file, UTC)


def test_missing_grid():
    with api({"executable": {"uuid": ID, "hash": {"sha1": "a" * 40}}}):
        (file,) = module.handler(query())["results"]["Object"]
    check(file)
