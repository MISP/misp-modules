from misp_modules.modules.expansion import eset_connect_executable as module
from tests.eset_connect_helpers import END, ID, TIME, UTC, api, check, fields, query


def test_binary():
    row = dict(
        uuid=ID,
        displayName="editor.exe",
        fileSize="0",
        hashSha2256="B" * 64,
        hashMd5="1" * 32,
        isBlocked=False,
        applicationDisplayName="Editor",
        developerDisplayName="Example",
        firstOccurTime=TIME,
        lastExecuteTime=END,
        liveGridFindings={"firstOccurTime": "2023-01-01T00:00:00Z", "reputation": 0},
    )
    with api({"executable": row}) as send:
        binary, software, grid = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/v1/executables/" + ID)
    assert fields(binary)["sha256"] == "b" * 64 and fields(binary)["size-in-bytes"] == "0"
    assert fields(binary)["state"] == "not blocked"
    assert fields(software)["vendor"] == "Example"
    assert software["ObjectReference"][0]["referenced_uuid"] == binary["uuid"]
    check(binary, UTC, END)
    check(software)
    check(grid, "2023-01-01T00:00:00+00:00")


def test_only_last():
    with api({"executable": {"uuid": ID, "hashSha1": "a" * 40, "lastExecuteTime": END}}):
        (binary,) = module.handler(query())["results"]["Object"]
    check(binary, None, END)
