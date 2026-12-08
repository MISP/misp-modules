import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import jupyter_report_notebook as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {}


def _call(preview=True, **params):
    return module.handler(
        json.dumps(
            {
                "data": {"Event": {"uuid": EVENT, "info": "do not send this event text"}},
                "params": {**PARAMS, **params, **({"dry_run": False} if not preview else {})},
            }
        )
    )


def _assert_receipt(result, status):
    assert "error" not in result, result
    assert result["result_key"] == "jupyter_report_notebook"
    data = result["data"]
    assert data["status"] == status
    (annotation,) = data["Object"]
    assert annotation["name"] == "annotation"
    assert annotation["first_seen"] == annotation["last_seen"]
    assert annotation["first_seen"]
    assert annotation["ObjectReference"][0]["referenced_uuid"] == EVENT
    assert all(not attr["to_ids"] for attr in annotation["Attribute"])
    return data


def test_dry_run_and_reject_unexpected_parameters(monkeypatch):
    apply = Mock(side_effect=AssertionError("dry run must not execute"))
    monkeypatch.setattr(module, "_apply", apply)
    assert _call()["data"]["dry_run"] is True
    assert "Object" not in _call()["data"]
    assert "error" in _call(endpoint="https://attacker.example")
    assert "error" in _call(dry_run="maybe")
    assert "error" in module.handler(json.dumps({"data": {"Event": {"uuid": "invalid"}}, "params": PARAMS}))
    apply.assert_not_called()


def test_only_configured_notebook_and_uuid_are_passed_to_papermill(tmp_path, monkeypatch):
    from pathlib import Path

    notebook = tmp_path / "report.ipynb"
    notebook.write_text("{}")
    monkeypatch.setenv("MISP_JUPYTER_REPORT_NOTEBOOK", str(notebook))

    def run(args, **kwargs):
        assert args[:2] == ["papermill", str(notebook)]
        assert args[3:] == [
            "--kernel",
            "python3",
            "--parameters_raw",
            "misp_event_uuid",
            EVENT,
            "--execution-timeout",
            "240",
            "--no-progress-bar",
        ]
        assert kwargs["timeout"] == 300
        assert kwargs["check"] is True
        Path(args[2]).write_text("private data")

    execution = Mock(side_effect=run)
    monkeypatch.setattr(module.subprocess, "run", execution)
    result = _call(False)
    _assert_receipt(result, "completed")
    assert "private data" not in json.dumps(result)
    assert not Path(execution.call_args.args[0][2]).exists()
    assert "error" in _call(False, notebook="different.ipynb")
    execution.side_effect = module.subprocess.TimeoutExpired("papermill", 300)
    assert "timed out" in _call(False)["error"]
