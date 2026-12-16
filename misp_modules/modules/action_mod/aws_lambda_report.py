"""Queue a preconfigured AWS Lambda event reporting function."""

import json
import os
import re
from datetime import datetime, timezone
from uuid import UUID

from pymisp import MISPObject

from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "aws_lambda_report"
REFERENCE = "https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html"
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
    "name": "AWS Lambda Reporting Job",
    "description": "Queue a preconfigured AWS Lambda event reporting function.",
    "module-type": ["action"],
    "requirements": [
        "pymisp",
        "boto3 on the module server",
        "An AWS role with lambda:InvokeFunction for the reporting function",
    ],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "AWS Lambda Reporting Job"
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
    function = os.getenv("MISP_AWS_LAMBDA_FUNCTION_ARN", "")
    arn = re.fullmatch(
        r"arn:aws(?:-[a-z0-9-]+)?:lambda:([a-z0-9-]+):[0-9]{12}:function:[a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_-]{1,128}",
        function,
    )
    if arn is None:
        raise ResponseError("Set MISP_AWS_LAMBDA_FUNCTION_ARN to a qualified reporting function ARN.")
    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        raise ResponseError("Install boto3 on the module server.") from None
    try:
        client = boto3.client(
            "lambda",
            region_name=arn[1],
            config=Config(connect_timeout=5, read_timeout=30, retries={"total_max_attempts": 1}),
        )
        result = client.invoke(
            FunctionName=function,
            InvocationType="Event",
            Payload=json.dumps({"misp_event_uuid": event_uuid}).encode("utf-8"),
        )
    except (BotoCoreError, ClientError):
        raise ResponseError("Lambda did not confirm the submission. Check AWS before retrying.") from None
    if result.get("StatusCode") != 202:
        raise ResponseError("Lambda did not acknowledge a queued invocation.")
    return {"status": "queued"}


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
        return {"error": "Invalid AWS Lambda request, configuration or response. Check the console before retrying."}


def introspection():
    return {"topics": ["Automation and workflows"], "config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
