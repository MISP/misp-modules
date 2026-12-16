import pytest

from misp_modules.modules.expansion import google_chronicle_reference_list as module
from tests.chronicle_helpers import BASE, PARENT, START, api, check, fields, query


@pytest.mark.parametrize(
    "kind,value,entry,syntax",
    [("ip-src", "192.0.2.3", "192.0.2.0/24", "CIDR"), ("domain", "EXAMPLE.org", "example.org", "PLAIN_TEXT_STRING")],
)
def test_membership(kind, value, entry, syntax):
    row = {
        "name": PARENT + "/referenceLists/list",
        "syntaxType": "REFERENCE_LIST_SYNTAX_TYPE_" + syntax,
        "entries": [{"value": entry}, {"value": "private"}],
        "revisionCreateTime": START,
    }
    with api(row) as get:
        (note,) = module.handler(query(kind, value, reference_list="list"))["results"]["Object"]
    assert get.call_args.args == (BASE + "/referenceLists/list",)
    assert value not in str(get.call_args)
    assert "Matched" in fields(note)["text"] and "private" not in str(note)
    check(note)


def test_no_regex():
    with api({"name": PARENT + "/referenceLists/list", "syntaxType": "REFERENCE_LIST_SYNTAX_TYPE_REGEX"}):
        assert "error" in module.handler(query("domain", "example.org", reference_list="list"))


@pytest.mark.parametrize("settings", [{}, {"syntaxType": "REFERENCE_LIST_SYNTAX_TYPE_UNSPECIFIED"}])
def test_default_text_syntax(settings):
    row = {"name": PARENT + "/referenceLists/list", "entries": [{"value": "EXAMPLE.ORG"}], **settings}
    with api(row):
        (note,) = module.handler(query("domain", "example.org", reference_list="list"))["results"]["Object"]
    assert "Matched" in fields(note)["text"]
