from misp_modules.modules.expansion import symantec_process_chain as module
from tests.symantec_helpers import END, SHA256, SOURCE, api, check, fields, query


def edge(obj):
    (ref,) = obj["ObjectReference"]
    return ref["relationship_type"], ref["referenced_uuid"]


def test_ses_parent_and_child():
    data = {
        "file": SHA256,
        "chain": [
            {
                "parent": {"file": "b" * 64, "processName": "parent.exe", "parent": "c" * 64, "lastSeen": "2024-09-24"},
                "child": {"file": "d" * 64, "processName": "child.exe", "parent": SHA256},
            }
        ],
    }
    with api(data) as request:
        parent, process, ancestor, child, child_process = module.handler(query())["results"]["Object"]
    assert request.call_args.args[1].endswith(f"/v1/threat-intel/processchain/file/{SHA256}")
    assert edge(parent) == ("parent-of", SOURCE)
    assert edge(process) == ("executes", parent["uuid"])
    assert fields(process) == {"name": "parent.exe"}
    assert edge(ancestor) == ("parent-of", parent["uuid"])
    assert fields(ancestor) == {"sha256": "c" * 64}
    assert edge(child) == ("child-of", SOURCE)
    assert edge(child_process) == ("executes", child["uuid"])
    check(parent, last=END)
    assert process["last_seen"] == process["Attribute"][0]["last_seen"] == END
    check(child)


def test_ranked_cbx_lineages():
    data = {
        "file": SHA256,
        "chain": [
            {"parent": {"file": "b" * 64, "process_name": "first.exe", "parent": {"file": "c" * 64}}},
            {"parent": {"file": "d" * 64}},
        ],
    }
    with api(data) as request:
        first, process, ancestor, second = module.handler(query(region="cbx-eu"))["results"]["Object"]
    assert request.call_args.args[1].endswith(f"/common/threat-intel/v1/process-chain/file/{SHA256}")
    assert edge(ancestor) == ("parent-of", first["uuid"])
    assert fields(process) == {"name": "first.exe"}
    assert first["comment"].endswith("#1") and second["comment"].endswith("#2")
    check(first)
    check(second)


def test_no_lineage_or_invalid_response():
    with api({"file": SHA256}, {"file": SHA256, "chain": [{"parent": "bad"}]}):
        (note,) = module.handler(query())["results"]["Object"]
        assert "error" in module.handler(query())
    assert note["name"] == "annotation"
    check(note)
