"""Run a local administrator-configured event reporting notebook with Papermill."""

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "jupyter_report_notebook"
REFERENCE = "https://papermill.readthedocs.io/en/latest/usage-execute.html"
returns = "data"
moduleconfig = {
    "params": {
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "Jupyter Reporting Notebook",
    "description": "Run a local administrator-configured event reporting notebook with Papermill.",
    "module-type": ["action"],
    "requirements": ["pymisp", "papermill and a Python 3 kernel on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "Jupyter Reporting Notebook"
    obj.add_attribute("ref", value=REFERENCE, to_ids=False)
    obj.add_attribute(
        "text",
        value=json.dumps({"target": target, "operation": operation, **outcome}, sort_keys=True),
        to_ids=False,
        disable_correlation=True,
    )
    observed = datetime.now(timezone.utc)
    set_observation_window(obj, first=observed, last=observed)
    obj.add_reference(event_uuid, "related-to")
    return json.loads(obj.to_json())


def _apply(event_uuid):
    configured_notebook = Path(os.getenv("MISP_JUPYTER_REPORT_NOTEBOOK", ""))
    if (
        not configured_notebook.is_absolute()
        or configured_notebook.suffix != ".ipynb"
        or not configured_notebook.is_file()
    ):
        raise ResponseError("Set MISP_JUPYTER_REPORT_NOTEBOOK to an absolute, administrator-controlled notebook path.")
    notebook = configured_notebook.resolve(strict=True)
    with TemporaryDirectory(prefix="misp-report-") as directory:
        output = Path(directory) / "report.ipynb"
        try:
            subprocess.run(
                [
                    "papermill",
                    str(notebook),
                    str(output),
                    "--kernel",
                    "python3",
                    "--parameters_raw",
                    "misp_event_uuid",
                    event_uuid,
                    "--execution-timeout",
                    "240",
                    "--no-progress-bar",
                ],
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=300,
                check=True,
            )
        except FileNotFoundError:
            raise ResponseError("Install Papermill on the module server.") from None
        except subprocess.TimeoutExpired:
            raise ResponseError("Papermill timed out. Check notebook side effects before retrying.") from None
        except (subprocess.CalledProcessError, OSError):
            raise ResponseError(
                "Papermill did not complete successfully. Check notebook side effects before retrying."
            ) from None
        if not output.is_file():
            raise ResponseError("Papermill did not produce the reporting notebook.")
    return {"status": "completed"}


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or not isinstance(params := request.get("params"), dict):
            raise ResponseError("The workflow request and params must be objects.")
        if set(params) - moduleconfig["params"].keys():
            raise ResponseError("Unsupported workflow parameters. Configure API access on the module server.")
        event = request.get("data")
        if isinstance(event, list) and len(event) == 1:
            event = event[0]
        if isinstance(event, dict) and isinstance(event.get("Event"), dict):
            event = event["Event"]
        if not isinstance(event, dict) or event.get("deleted") in (True, "1", "true"):
            raise ResponseError("Select one active MISP event.")
        event_uuid = str(UUID(event["uuid"]))
        mode = params.get("dry_run")
        mode = "true" if mode in (None, "") else str(mode).strip().lower()
        if mode not in ("true", "false"):
            raise ResponseError("dry_run must be true or false.")
        operation, target = ("report", event_uuid)
        result = {"dry_run": mode == "true", "event_uuid": event_uuid, "operation": operation, "target": target}
        if mode == "false":
            outcome = _apply(event_uuid)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid Jupyter request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
