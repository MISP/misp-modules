from misp_modules.modules.expansion import microsoft_graph_profile as module
from tests.graph_helpers import END, SOURCE, TIME, UTC, api, check_window, fields, query

PROFILE = {
    "id": "abc",
    "kind": "actor",
    "title": "Example Actor",
    "aliases": ["Alias", "Alias", "Example Actor"],
    "firstActiveDateTime": TIME,
    "description": {"content": "Profile", "format": "markdown"},
}


def test_actor_profile():
    indicator = {
        "id": "xyz",
        "firstSeenDateTime": END,
        "lastSeenDateTime": None,
        "artifact": {"@odata.type": "#microsoft.graph.security.hostname", "id": "example.org"},
    }
    with api(PROFILE, {"value": [indicator]}) as send:
        actor, host = module.handler(query())["results"]["Object"]
    get, indicators = send.call_args_list
    assert get.args[1].endswith("/threatIntelligence/intelProfiles/abc")
    assert indicators.args[1] == get.args[1] + "/indicators"
    assert actor["name"] == "intrusion-set" and fields(actor) == {
        "name": "Example Actor",
        "aliases": "Alias",
        "description": "Profile",
    }
    assert {r["referenced_uuid"] for r in actor["ObjectReference"]} == {SOURCE, host["uuid"]}
    check_window(actor, UTC)
    check_window(host, END)


def test_actor_name_search():
    with api({"value": [dict(PROFILE, kind="tool"), PROFILE]}) as send:
        (actor,) = module.handler(query("Example Actor", "threat-actor"))["results"]["Object"]
    assert send.call_count == 1 and send.call_args.kwargs["params"] == {"$search": '"Example Actor"', "$top": 10}
    assert actor["name"] == "intrusion-set"


def test_tool_profile_is_software():
    with api(dict(PROFILE, kind="tool", title="Example Tool"), {"value": []}):
        (tool,) = module.handler(query())["results"]["Object"]
    assert tool["name"] == "software" and fields(tool)["name"] == "Example Tool"
    assert "Alias" in tool["comment"]
    check_window(tool, UTC)


def test_future_kind_and_explicit_observations():
    with api(dict(PROFILE, kind="unknownFutureValue", firstSeenDateTime=END), {"value": []}):
        (report,) = module.handler(query())["results"]["Object"]
    assert report["name"] == "report"
    check_window(report, END)
