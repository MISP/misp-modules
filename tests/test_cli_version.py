import json
import subprocess
import sys
import unittest
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from unittest import mock

import pytest
from tornado.testing import AsyncHTTPTestCase
from tornado.web import Application

import misp_modules
from misp_modules import __main__ as server

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


@pytest.fixture(autouse=True)
def clear_version_cache():
    misp_modules.get_version.cache_clear()
    yield
    misp_modules.get_version.cache_clear()


class TestCliVersion(unittest.TestCase):
    def test_version_flags_print_the_checkout_version_and_exit(self):
        root = Path(__file__).resolve().parents[1]
        with (root / "pyproject.toml").open("rb") as stream:
            expected = tomllib.load(stream)["project"]["version"]
        for flag in ("-v", "--version"):
            with self.subTest(flag=flag):
                result = subprocess.run(
                    [sys.executable, "-m", "misp_modules", flag],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), f"misp-modules {expected}")


def test_source_version_wins_over_stale_editable_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(misp_modules, "__file__", str(tmp_path / "misp_modules" / "__init__.py"))
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "misp-modules"\nversion = "3.2.0rc1"\n')
    with mock.patch("importlib.metadata.version", return_value="3.1.0") as metadata:
        assert misp_modules.get_version() == "3.2.0rc1"
        # A running service should keep reporting the code it started with.
        (tmp_path / "pyproject.toml").write_text('[project]\nname = "misp-modules"\nversion = "3.2.0"\n')
        assert misp_modules.get_version() == "3.2.0rc1"
        metadata.assert_not_called()


@pytest.mark.parametrize(
    "contents",
    [None, "invalid TOML", '[project]\nname = "other"\nversion = "1"', '[project]\nname = "misp-modules"'],
)
def test_installed_version_ignores_unrelated_projects(tmp_path, monkeypatch, contents):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "misp-modules"\nversion = "0.0.1"')
    site = tmp_path / "site-packages"
    site.mkdir()
    monkeypatch.setattr(misp_modules, "__file__", str(site / "misp_modules" / "__init__.py"))
    if contents is not None:
        (site / "pyproject.toml").write_text(contents)
    with mock.patch("importlib.metadata.version", return_value="3.1.0") as metadata:
        assert misp_modules.get_version() == "3.1.0"
        metadata.assert_called_once_with("misp-modules")


def test_unknown_version_when_both_sources_are_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(misp_modules, "__file__", str(tmp_path / "misp_modules" / "__init__.py"))
    monkeypatch.setattr(sys, "argv", ["misp-modules", "--version"])
    with mock.patch("importlib.metadata.version", side_effect=PackageNotFoundError), pytest.raises(SystemExit) as exc:
        server.main()
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "misp-modules unknown"


class TestVersionEndpoint(AsyncHTTPTestCase):
    def get_app(self):
        return Application([(r"/version", server.VersionCheck)])

    def test_service_version(self):
        with mock.patch.object(misp_modules, "get_version", return_value="3.2.0rc1"):
            response = self.fetch("/version")
        assert response.code == 200
        assert response.headers["Content-Type"].startswith("application/json")
        assert json.loads(response.body) == {"version": "3.2.0rc1"}

    def test_unavailable_version(self):
        with mock.patch.object(misp_modules, "get_version", side_effect=ValueError):
            response = self.fetch("/version")
        assert response.code == 500
        assert json.loads(response.body) == {"error": "Version lookup failed"}
