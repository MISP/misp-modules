from misp_modules.modules.expansion import eset_connect_incident as module
from tests.eset_connect_helpers import END, ID, SOURCE, TIME, UTC, api, check, fields, query


def test_incident():
    row = dict(
        uuid=ID,
        displayName="Case",
        description="Example",
        status="INCIDENT_STATUS_OPEN",
        severity="INCIDENT_SEVERITY_LEVEL_HIGH",
        createTime=TIME,
        updateTime=END,
        mitreTechniqueIds=["T1059"],
        affectedAssets=[{"deviceUuid": SOURCE}],
        indicatorUuids=[ID],
    )
    with api({"incident": row}) as send:
        (incident,) = module.handler(query())["results"]["Object"]
    assert send.call_args.args[1].endswith("/v3/incidents/" + ID)
    assert fields(incident)["investigation_status"] == row["status"]
    assert fields(incident)["criticality"] == row["severity"]
    assert "T1059" in incident["comment"] and SOURCE in incident["comment"] and ID in incident["comment"]
    check(incident)


def test_partial_window():
    with api({"incident": {"uuid": ID, "first_seen": TIME, "updateTime": END}}):
        (obj,) = module.handler(query())["results"]["Object"]
    check(obj, UTC)
