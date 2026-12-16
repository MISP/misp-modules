from misp_modules.modules.expansion import eset_connect_indicator as module
from tests.eset_connect_helpers import END, ID, TIME, UTC, api, check, fields, query


def test_indicator():
    row = {
        "uuid": ID,
        "@timestamp": END,
        "host": {"hostname": "pc"},
        "file": {"name": "a.exe", "hash": {"sha256": "a" * 64}},
        "url": {"full": "https://example.org"},
        "source": {"ip": "192.0.2.1", "port": "4444"},
        "destination": {"domain": "example.org", "port": "443"},
        "threat": {
            "indicator": {"ip": "192.0.2.2", "first_seen": TIME, "last_seen": END},
            "enrichments": [{"indicator": {"name": "One", "last_seen": TIME}}, {"indicator": {"ip": "192.0.2.3"}}],
        },
    }
    with api({"indicator": row}) as send:
        report, file, url, src, dst, ip, note, other = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/v3/indicators/" + ID)
    assert send.call_args.kwargs["params"]["view"] == "INDICATOR_VIEW_FULL"
    assert fields(report)["hostname"] == "pc" and fields(file)["sha256"] == "a" * 64
    assert fields(src)["ip-src"] == "192.0.2.1" and fields(dst)["dst-port"] == "443"
    assert ip["ObjectReference"][0]["referenced_uuid"] == report["uuid"]
    for obj in (report, file, url, src, dst):
        check(obj, END, END)
    check(ip, UTC, END)
    check(note, None, UTC)
    check(other)


def test_credential_url_excluded():
    with api({"indicator": {"uuid": ID, "url": {"full": "https://user:private@example.org"}}}):
        (report,) = module.handler(query())["results"]["Object"]
    assert "private" not in str(report)
