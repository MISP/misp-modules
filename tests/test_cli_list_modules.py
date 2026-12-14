import sys
from unittest.mock import Mock, patch

import pytest

from misp_modules import __main__ as server


@pytest.fixture
def discovery(tmp_path, monkeypatch):
    # Limit discovery to a temporary module tree, using the real loader for both roots.
    root = tmp_path / "modules" / "expansion"
    root.mkdir(parents=True)
    monkeypatch.setattr(server.importlib.resources, "files", lambda package: tmp_path)
    monkeypatch.setattr(server.misp_modules, "promote_lib_to_root", Mock())
    monkeypatch.setattr(server, "LOGGER", Mock())
    monkeypatch.setattr(server.tornado.httpserver, "HTTPServer", Mock())
    monkeypatch.setattr(server.openapi_builder, "build_document", Mock())
    monkeypatch.setattr(sys, "argv", ["misp-modules", "--list-modules"])
    with patch.dict(sys.modules):
        yield root
    server.tornado.httpserver.HTTPServer.assert_not_called()
    server.openapi_builder.build_document.assert_not_called()


def test_list_modules_uses_server_discovery_and_custom_overrides(discovery, tmp_path, capsys):
    for name in ("zulu", "bravo"):
        (discovery / f"{name}.py").touch()
        module = Mock()
        module.version.return_value = {"version": 1.5, "config": ["private"]}
        sys.modules[f"misp_modules.modules.expansion.{name}"] = module

    custom = tmp_path / "custom" / "import_mod"
    custom.mkdir(parents=True)
    (custom / "alpha.py").write_text("print('import message')\ndef version(): return {'version': 0}\n")
    (custom / "bravo.py").write_text("def version(): return {'version': '2.0-local'}\n")
    (custom / "unavailable.py").write_text("raise ImportError('missing dependency')\n")
    (custom / "_private.py").write_text("raise AssertionError()\n")
    sys.argv.extend(["--custom", str(custom.parent)])

    assert server.main() == 0
    output = capsys.readouterr()
    assert output.out.splitlines() == ["alpha\t0", "bravo\t2.0-local", "zulu\t1.5"]
    assert "import message" in output.err
    server.LOGGER.warning.assert_called_once()


def test_list_modules_keeps_entries_with_missing_or_broken_versions(discovery, capsys):
    for name, metadata in (("bad", RuntimeError()), ("empty", {"version": " "}), ("missing", {})):
        (discovery / f"{name}.py").touch()
        module = Mock()
        module.version.side_effect = [metadata]
        sys.modules[f"misp_modules.modules.expansion.{name}"] = module

    assert server.main() == 0
    assert capsys.readouterr().out.splitlines() == ["bad\tunknown", "empty\tunknown", "missing\tunknown"]


def test_no_modules_is_an_empty_listing(discovery, capsys):
    assert server.main() == 0
    assert capsys.readouterr().out == ""
