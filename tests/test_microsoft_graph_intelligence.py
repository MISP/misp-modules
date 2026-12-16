import json

import pytest

from misp_modules.lib import microsoft_graph as graph
from misp_modules.lib import microsoft_graph_intelligence as intel
from tests.graph_helpers import END, TIME, UTC, check_window, fields


@pytest.mark.parametrize(
    "kind,value,template,relation",
    [
        ("sha-256", "a" * 64, "file", "sha256"),
        ("url", "https://example.org", "url", "url"),
        ("unknown", "value", "annotation", "text"),
        ("sha1", "invalid", "annotation", "text"),
    ],
)
def test_unclassified_artifact(kind, value, template, relation):
    row = {"artifact": {"@odata.type": "#microsoft.graph.security.unclassifiedArtifact", "kind": kind, "value": value}}
    obj = json.loads(intel._indicator(row).to_json())
    assert obj["name"] == template and value in fields(obj)[relation]
    check_window(obj)


def test_partial_indicator_window_is_not_mixed_with_host_history():
    artifact = {
        "@odata.type": "#microsoft.graph.security.ipAddress",
        "id": "2001:0db8::1",
        "firstSeenDateTime": TIME,
        "lastSeenDateTime": END,
    }
    obj = json.loads(intel._indicator({"artifact": artifact, "lastSeenDateTime": END}).to_json())
    assert fields(obj)["ip"] == "2001:db8::1"
    check_window(obj, None, END)
    check_window(json.loads(intel._indicator({"artifact": artifact}).to_json()), UTC, END)


def test_missing_artifact():
    with pytest.raises(graph.GraphError):
        intel._indicator({"id": "abc"})
