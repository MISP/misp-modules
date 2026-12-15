"""Check the capabilities advertised to clients without querying any providers."""

import ast
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import misp_modules
from misp_modules import __main__ as service
from misp_modules.modules import expansion

MODULES = sorted(filter(misp_modules.is_valid_module, Path(expansion.__file__).parent.iterdir()))


@pytest.fixture(autouse=True)
def module_import_path(monkeypatch):
    # Some modules import helpers from lib directly, as in the server's promote_lib_to_root().
    monkeypatch.syspath_prepend(str(Path(misp_modules.__file__).parent / "lib"))


def literal_argument(call, keyword):
    value = call.args[0] if call.args else next((kw.value for kw in call.keywords if kw.arg == keyword), None)
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value


def literal_outputs(path):
    """Check direct constructors. Shared parsers and dynamic names need module-specific tests."""
    objects, attributes = set(), set()
    for call in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(call, ast.Dict):
            # Simplified result rows can use a single type or offer a choice of types.
            fields = {k.value: v for k, v in zip(call.keys, call.values) if isinstance(k, ast.Constant)}
            if "values" in fields:
                types = fields.get("types", fields.get("type"))
                values = types.elts if isinstance(types, ast.List) else [types]
                attributes.update(v.value for v in values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name == "MISPObject":
            if template := literal_argument(call, "name"):
                objects.add(template)
        elif name == "add_attribute" and isinstance(func, ast.Attribute):
            # Object.add_attribute takes an object relation, not a standalone attribute type.
            owner = func.value
            receiver = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", None)
            if receiver in ("event", "misp_event") and (kind := literal_argument(call, "type")):
                attributes.add(kind)
    return objects, attributes


@pytest.mark.parametrize("path", MODULES, ids=lambda path: path.stem)
def test_expansion_output_metadata(path):
    module = pytest.importorskip(f"{expansion.__name__}.{path.stem}", exc_type=ImportError)
    metadata = module.introspection()
    for key in ("objects", "output"):
        values = metadata[key]
        assert isinstance(values, list)
        assert all(isinstance(value, str) and value.strip() for value in values)
        assert len(values) == len(set(values))
    assert isinstance(metadata["analyst_data"], bool)
    for key in ("objects_dynamic", "output_dynamic"):
        assert isinstance(metadata.get(key, False), bool)
    if "whois" in metadata["objects"]:
        assert isinstance(metadata["whois_creation_date"], bool)
    else:
        assert "whois_creation_date" not in metadata
    if metadata.get("format") == "misp_standard":
        assert not {"MISP objects", "MISPObject", "freetext"}.intersection(metadata["output"])

    objects, attributes = literal_outputs(path)
    assert objects <= set(metadata["objects"])
    assert attributes <= set(metadata["output"])


def test_modules_exposes_expansion_outputs(monkeypatch):
    from misp_modules.modules.expansion import hashlookup, rdap, securitytrails, virustotal, whois

    modules = (hashlookup, rdap, securitytrails, virustotal, whois)
    handlers = {}
    for module in modules:
        name = module.__name__.split(".")[-1]
        handlers[name] = module
        handlers[f"type:{name}"] = "expansion"
    monkeypatch.setattr(service, "MODULES_HANDLERS", handlers)
    entries = json.loads(service.ListModules._build_handlers_data())
    metadata = {entry["name"]: entry["mispattributes"] for entry in entries}

    assert metadata["hashlookup"]["objects"] == ["hashlookup"]
    assert metadata["hashlookup"]["output"] == []
    assert metadata["whois"]["objects"] == []
    assert metadata["whois"]["output"] == ["freetext"]
    assert metadata["rdap"]["whois_creation_date"] is True
    assert metadata["securitytrails"]["output"] == ["domain"]
    assert metadata["virustotal"]["whois_creation_date"] is False
    assert "virustotal-report" in metadata["virustotal"]["objects"]


def test_iprep_keeps_separate_result_types():
    from misp_modules.modules.expansion import iprep

    with patch.object(iprep.requests, "get") as get:
        get.return_value.json.return_value = {"example": {"context": "test", "last_seen": "2026-01-01"}}
        errors, rows = iprep.parse_iprep("192.0.2.1", "test")
    assert not errors
    assert [row["types"] for row in rows] == [["text"], ["freetext"]]
    assert iprep.introspection()["output"] == ["text", "freetext"]
