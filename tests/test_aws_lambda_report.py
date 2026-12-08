import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import aws_lambda_report as module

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
    assert result["result_key"] == "aws_lambda_report"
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


def test_invoke_only_configured_function_asynchronously(monkeypatch):
    import sys
    from types import SimpleNamespace

    monkeypatch.setitem(sys.modules, "botocore.config", SimpleNamespace(Config=Mock()))
    monkeypatch.setitem(
        sys.modules, "botocore.exceptions", SimpleNamespace(BotoCoreError=ValueError, ClientError=RuntimeError)
    )
    invoke = Mock(return_value={"StatusCode": 202})
    client = Mock(return_value=SimpleNamespace(invoke=invoke))
    monkeypatch.setitem(sys.modules, "boto3", SimpleNamespace(client=client))
    arn = "arn:aws:lambda:eu-west-1:123456789012:function:Reporting:stable"
    monkeypatch.setenv("MISP_AWS_LAMBDA_FUNCTION_ARN", arn)
    _assert_receipt(_call(False), "queued")
    assert client.call_args.kwargs["region_name"] == "eu-west-1"
    invoke.assert_called_once_with(
        FunctionName=arn,
        InvocationType="Event",
        Payload=json.dumps({"misp_event_uuid": EVENT}).encode(),
    )
    invoke.side_effect = RuntimeError("credential dump")
    assert "credential" not in _call(False)["error"]
    monkeypatch.setenv("MISP_AWS_LAMBDA_FUNCTION_ARN", arn.rsplit(":", 1)[0])
    assert "qualified" in _call(False)["error"]
