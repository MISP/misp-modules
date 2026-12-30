"""Check the capabilities advertised to clients without querying any providers."""

import ast
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import misp_modules
from misp_modules import __main__ as service
from misp_modules.modules import expansion

EXPANSION = Path(expansion.__file__).parent
LIB = Path(misp_modules.__file__).parent / "lib"
MODULES = sorted(filter(misp_modules.is_valid_module, EXPANSION.iterdir()))

# Include the sources that build results on behalf of the module. The enrichment
# parser inherits the legacy advisory parsers used by cve.
VULNERABILITY_PARSER = EXPANSION / "_vulnerability_parser" / "vulnerability_parser.py"
CARBONBLACK = LIB / "carbonblack"
SHARED_PARSERS = {
    "atlas_collect": [
        EXPANSION / "_atlas" / "collector.py",
        EXPANSION / "_atlas" / "dns_results.py",
        EXPANSION / "_atlas" / "objects.py",
        EXPANSION / "_atlas" / "tls_results.py",
    ],
    "carbonblack_cloud_alert": [CARBONBLACK / "__init__.py", CARBONBLACK / "process.py", CARBONBLACK / "report.py"],
    "carbonblack_cloud_device": [CARBONBLACK / "__init__.py", CARBONBLACK / "device.py"],
    "carbonblack_cloud_observation": [
        CARBONBLACK / "__init__.py",
        CARBONBLACK / "process.py",
        CARBONBLACK / "report.py",
    ],
    "carbonblack_cloud_process": [CARBONBLACK / "__init__.py", CARBONBLACK / "process.py"],
    "carbonblack_edr_alert": [CARBONBLACK / "__init__.py", CARBONBLACK / "process.py", CARBONBLACK / "report.py"],
    "carbonblack_edr_binary": [CARBONBLACK / "__init__.py"],
    "carbonblack_edr_process": [CARBONBLACK / "__init__.py", CARBONBLACK / "process.py"],
    "carbonblack_edr_sensor": [CARBONBLACK / "__init__.py", CARBONBLACK / "device.py"],
    "cve": [VULNERABILITY_PARSER],
    "file_metadata": [LIB / "file_metadata.py"],
    "joesandbox_query": [LIB / "joe_parser.py"],
    "lastline_query": [LIB / "lastline_api.py"],
    "lookyloo": [EXPANSION / "_lookyloo.py"],
    "lookyloo_capture": [EXPANSION / "_lookyloo.py"],
    "malwagon": [EXPANSION / "_malwagon_api.py"],
    "malwagon_submit": [EXPANSION / "_malwagon_api.py"],
    "plum_island": [LIB / "plum_island.py"],
    "plum_island_search": [LIB / "plum_island.py"],
    "vulnerability_lookup": [VULNERABILITY_PARSER, EXPANSION / "_vulnerability_parser" / "enrichment.py"],
}


@pytest.fixture(autouse=True)
def module_import_path(monkeypatch):
    # Some modules import helpers from lib directly, as in the server's promote_lib_to_root().
    monkeypatch.syspath_prepend(str(LIB))


def literal_argument(call, keyword, position=0):
    if len(call.args) > position:
        value = call.args[position]
    else:
        value = next((kw.value for kw in call.keywords if kw.arg == keyword), None)
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value


def literal_outputs(path):
    """Collect literal outputs without treating object relations as standalone types."""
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
        if name in (
            "MISPObject",
            "_custom_object",
            "_new_object",
            "new_object",
            "new_enrichment_object",
            "make_object",
        ):
            if template := literal_argument(call, "template" if name == "make_object" else "name"):
                objects.add(template)
        elif name == "_object":
            # Common expansion helper signature is _object(event, source, name, ...).
            if template := literal_argument(call, "name", position=2):
                objects.add(template)
        elif name == "add_attribute" and isinstance(func, ast.Attribute):
            # Object.add_attribute takes an object relation, not a standalone attribute type.
            owner = func.value
            receiver = owner.id if isinstance(owner, ast.Name) else getattr(owner, "attr", None)
            if receiver in ("event", "misp_event", "mispEvent") and (kind := literal_argument(call, "type")):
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
    if metadata.get("format") == "misp_standard":
        assert not {"MISP objects", "MISPObject", "freetext"}.intersection(metadata["output"])

    for source in [path, *SHARED_PARSERS.get(path.stem, [])]:
        objects, attributes = literal_outputs(source)
        for key, found in (("objects", objects), ("output", attributes)):
            missing = found.difference(metadata[key])
            assert not missing, f"{path.stem} must declare {sorted(missing)} in {key} (from {source.name})"


@pytest.mark.parametrize("name", ["email_security_check", "ssh_fingerprint", "tls_certificate_check"])
def test_version_exposes_module_settings(name):
    module = pytest.importorskip(f"{expansion.__name__}.{name}", exc_type=ImportError)
    assert module.version().get("config") == module.moduleconfig


@pytest.fixture(scope="module")
def topic_catalog():
    return json.loads((Path(__file__).resolve().parents[1] / "documentation/topics.json").read_text())


@pytest.mark.parametrize(
    "key", sorted(f"{folder.name}/{path.stem}" for folder, path in misp_modules.iterate_modules(LIB.parent / "modules"))
)
def test_introspection_topics_match_catalog(key, topic_catalog):
    package = "misp_modules.modules." + key.replace("/", ".")
    module = pytest.importorskip(package, exc_type=ImportError)
    expected = [topic for topic, keys in topic_catalog.items() if key in keys]
    assert expected and module.introspection()["topics"] == expected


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
    assert metadata["rdap"]["objects"] == ["whois"]
    assert metadata["securitytrails"]["output"] == ["domain"]
    assert metadata["securitytrails"]["topics"] == ["DNS and passive DNS", "Domains and WHOIS"]
    assert metadata["whois"]["topics"] == ["Domains and WHOIS"]
    assert "virustotal-report" in metadata["virustotal"]["objects"]


def test_iprep_keeps_separate_result_types():
    from misp_modules.modules.expansion import iprep

    with patch.object(iprep.requests, "get") as get:
        get.return_value.json.return_value = {"example": {"context": "test", "last_seen": "2026-01-01"}}
        errors, rows = iprep.parse_iprep("192.0.2.1", "test")
    assert not errors
    assert [row["types"] for row in rows] == [["text"], ["freetext"]]
    assert iprep.introspection()["output"] == ["text", "freetext"]
