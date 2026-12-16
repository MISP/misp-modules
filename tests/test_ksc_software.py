from misp_modules.modules.expansion import ksc_software as module
from tests.ksc_helpers import TIME, UTC, check, fields, query, typed, view


def test_software():
    row = {
        "wstrDisplayName": "Example",
        "wstrDisplayVersion": "1.0",
        "wstrPublisher": "Example Inc",
        "tmFirstAppear": typed("datetime", TIME),
    }
    with view(row, {"wstrDisplayName": "Example Plus"}) as post:
        (app,) = module.handler(query("text", "example"))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrViewName"] == "InvSrvViewName"
    assert params["wstrFilter"] == '(wstrDisplayName="example")'
    assert fields(app) == {"name": "Example", "version": "1.0", "vendor": "Example Inc"}
    check(app, UTC)


def test_missing_dates():
    with view({"wstrDisplayName": "Example"}):
        (app,) = module.handler(query("text", "Example"))["results"]["Object"]
    check(app)
