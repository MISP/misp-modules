import base64
import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from misp_modules.modules.expansion import capa

UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
SAMPLE = b"\x7fELF synthetic test data"
DIGEST = hashlib.sha256(SAMPLE).hexdigest()
REPORT = {
    "meta": {"version": "10.0.0", "sample": {"sha256": DIGEST, "path": "/tmp/internal/sample.bin"}},
    "rules": {
        "Example capability": {"meta": {"namespace": "example", "att&ck": [{"id": "T0000"}]}, "matches": [[{}, {}]]}
    },
}


def query(data=SAMPLE, **fields):
    return json.dumps(
        {
            "attribute": {
                "type": "attachment",
                "value": "sample.elf",
                "uuid": UUID,
                "data": base64.b64encode(data).decode(),
                **fields,
            }
        }
    )


def test_analysis_retains_capabilities_and_observation_window():
    with patch.object(capa, "_run", return_value=REPORT) as run:
        result = capa.handler(query(first_seen="2026-03-04T01:00:00Z", last_seen="2026-03-05T05:30:00Z"))
    run.assert_called_once_with(SAMPLE)
    file, report = result["results"]["Object"]
    assert [file["name"], report["name"]] == ["file", "annotation"]
    assert file["first_seen"] == "2026-03-04T01:00:00+00:00" and report["last_seen"] == "2026-03-05T05:30:00+00:00"
    raw = next(a["value"] for a in report["Attribute"] if a["object_relation"] == "text")
    assert "/tmp/internal" not in raw
    assert json.loads(raw)["capabilities"][0]["match_count"] == 1
    assert base64.b64decode(result["results"]["Attribute"][0]["data"]) == SAMPLE


def test_binary_runs_without_shell_and_temporary_input_is_removed(tmp_path, monkeypatch):
    executable = tmp_path / "capa"
    executable.touch(mode=0o700)
    monkeypatch.setenv("MISP_CAPA_BINARY", str(executable))
    paths = []

    def invoke(args, **kwargs):
        assert args[:2] == [str(executable), "--json"]
        assert "shell" not in kwargs and kwargs["timeout"] == 45
        sample = Path(args[2])
        paths.append(sample)
        assert sample.read_bytes() == SAMPLE
        kwargs["stdout"].write(json.dumps(REPORT).encode())
        return subprocess.CompletedProcess(args, 0)

    with patch.object(capa.subprocess, "run", side_effect=invoke):
        result = capa.handler(query())
    assert "results" in result and len(paths) == 1 and not paths[0].exists()


def test_unrecognized_attachment_does_not_run_executable():
    with patch.object(capa, "_run") as run:
        assert "PE and ELF" in capa.handler(query(b"plain text"))["error"]
    run.assert_not_called()


def test_mismatched_file_hash_and_timeout_are_reported():
    report = dict(REPORT, meta={"sample": {"sha256": "a" * 64}})
    with patch.object(capa, "_run", return_value=report):
        assert "does not match" in capa.handler(query())["error"]
    with patch.object(capa, "_run", side_effect=subprocess.TimeoutExpired("capa", 45)):
        assert capa.handler(query())["error"] == "capa attachment analysis timed out."
