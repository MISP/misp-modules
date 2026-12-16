from misp_modules.modules.expansion import google_chronicle_ioc_state as module
from tests.chronicle_helpers import ALPHA, PARENT, api, check, fields, query


def test_state():
    path = "/iocs/123/iocState"
    with api({"name": PARENT + path, "state": "MUTED"}, {"name": "wrong"}) as get:
        (note,) = module.handler(query())["results"]["Object"]
        assert "error" in module.handler(query())
    assert get.call_args.args == (ALPHA + path,)
    assert fields(note)["text"].endswith("MUTED")
    check(note)
