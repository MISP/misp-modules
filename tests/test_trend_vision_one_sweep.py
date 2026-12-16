import pytest

from misp_modules.modules.expansion import trend_vision_one_sweep as module
from tests.trend_vision_one_helpers import BASE, END, ID, START, api, check, fields, query


@pytest.mark.parametrize("hit,expected", [(True, "yes"), (False, "no")])
def test_complete_task(hit, expected):
    row = {
        "id": ID,
        "status": "succeeded",
        "isHit": hit,
        "reportId": "report-1",
        "resourceLocation": "https://example.org/private",
        "firstSeen": START,
        "lastSeen": END,
    }
    with api({"items": [{"id": "other"}, row]}) as get:
        (report,) = module.handler(query())["results"]["Object"]
    get.assert_called_once()
    assert get.call_args.args == (BASE + "/v3.0/threatintel/tasks",)
    assert get.call_args.kwargs["params"] == {"filter": f"id eq '{ID}'"}
    assert report["name"] == "report" and fields(report)["case-number"] == "report-1"
    assert "Hit: " + expected in fields(report)["summary"]
    assert "private" not in str(report)
    check(report, START, END)


@pytest.mark.parametrize(
    "status,hit",
    [("running", False), ("failed", False), ("notstarted", True), ("succeeded", "false"), ("succeeded", None)],
)
def test_no_inferred_hit(status, hit):
    with api(
        {
            "items": [
                {"id": "task-1", "status": status, "isHit": hit, "createdDateTime": START, "completedDateTime": END}
            ]
        }
    ):
        (report,) = module.handler(query("text", "task-1"))["results"]["Object"]
    assert fields(report)["summary"] == "Status: " + status
    check(report)


def test_invalid_or_unrelated_task():
    with api({"items": [{"id": "another", "status": "succeeded", "isHit": True}]}) as get:
        assert "error" in module.handler(query("text", "task'"))
        get.assert_not_called()
        (note,) = module.handler(query())["results"]["Object"]
    assert "No matching" in fields(note)["text"]
