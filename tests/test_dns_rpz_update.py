import json
from unittest.mock import Mock, patch

import dns.rdataclass
import dns.rrset
import pytest

from misp_modules.modules.action_mod import dns_rpz_update as module

EVENT = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"
TARGET = "example.org"
ORIGIN = "https://console.example.org"


def run(operation="block", target=TARGET, **params):
    return module.handler(
        json.dumps(
            {
                "data": [{"Event": {"uuid": EVENT}}],
                "params": {"operation": operation, "value": target, **params},
            }
        )
    )


def test_preview_and_invalid_input_make_no_api_calls():
    with patch.object(module.dns.query, "tcp") as request:
        data = run()["data"]
        assert data["dry_run"] is True and data["target"] == TARGET
        assert "Object" not in data
        for result in (run("unknown"), run(target="bad/value"), run(dry_run="maybe"), run(url="https://example.net")):
            assert "error" in result
        request.assert_not_called()
    assert module.handler() is False
    assert module.version()["module-type"] == ["action"]
    assert module.introspection()["config"]["params"]["dry_run"]["value"] == "true"


def assert_annotation(result, status):
    data = result["data"]
    assert data["status"] == status and data["dry_run"] is False
    (obj,) = data["Object"]
    assert obj["name"] == "annotation" and obj["first_seen"] == obj["last_seen"]
    assert obj["ObjectReference"][0]["referenced_uuid"] == EVENT
    assert not any(attr["to_ids"] for attr in obj["Attribute"])
    annotation = json.loads(next(attr["value"] for attr in obj["Attribute"] if attr["object_relation"] == "text"))
    assert annotation["status"] == status and annotation["target"] == data["target"]
    return data


KEY = "misp-rpz."
SECRET = "dGVzdC1rZXktZm9yLXJwei11cGRhdGVz"
ZONE = "policy."
OWNER = f"{TARGET}.{ZONE}"


@pytest.fixture
def settings(monkeypatch):
    for key, value in {
        "SERVER": "192.0.2.53",
        "PORT": "5353",
        "ZONE": ZONE,
        "TSIG_NAME": KEY,
        "TSIG_SECRET": SECRET,
    }.items():
        monkeypatch.setenv(f"DNS_RPZ_{key}", value)


@pytest.mark.parametrize("operation", ["block", "unblock"])
@pytest.mark.parametrize("suffix", ["rpz-client-ip", "rpz-ip", "rpz-nsdname", "rpz-nsip"])
def test_reserved_trigger_suffixes_are_rejected(settings, operation, suffix):
    with patch.object(module.dns.query, "tcp") as tcp:
        for dry_run in (True, False):
            result = run(operation, target=f"sample.example.{suffix.upper()}.", dry_run=dry_run)
            assert "RPZ trigger suffixes are reserved" in result["error"]
        tcp.assert_not_called()


def test_reserved_trigger_label_inside_hostname_is_allowed():
    assert run(target="rpz-ip.example.org")["data"]["target"] == "rpz-ip.example.org"


@pytest.mark.parametrize(("operation", "status"), [("block", "blocked"), ("unblock", "removal_acknowledged")])
def test_uses_signed_update_for_only_the_selected_policy(settings, operation, status):
    reply = Mock(had_tsig=True, rcode=Mock(return_value=module.dns.rcode.NOERROR))
    with patch.object(module.dns.query, "tcp", return_value=reply) as tcp:
        assert_annotation(run(operation, dry_run=False), status)
    update, server = tcp.call_args.args
    assert server == "192.0.2.53" and tcp.call_args.kwargs == {"port": 5353, "timeout": 8}
    parsed = module.dns.message.from_wire(update.to_wire(), keyring=module.dns.tsigkeyring.from_text({KEY: SECRET}))
    assert parsed.had_tsig and parsed.keyname.to_text() == KEY
    assert len(parsed.update) == 1
    (rrset,) = parsed.update
    assert rrset.name.to_text() == OWNER and next(iter(rrset)).target.to_text() == "."
    if operation == "block":
        assert rrset.ttl == 30
        assert len(parsed.prerequisite) == 1 and parsed.prerequisite[0].name.to_text() == OWNER
    else:
        assert rrset.deleting == dns.rdataclass.NONE and rrset.ttl == 0
        assert not parsed.prerequisite


@pytest.mark.parametrize("existing", [".", "different.example.net."])
def test_conflicting_owner_is_never_replaced(settings, existing):
    collision = Mock(had_tsig=True, rcode=Mock(return_value=module.dns.rcode.YXDOMAIN))
    read = Mock(
        had_tsig=True,
        flags=module.dns.flags.AA,
        rcode=Mock(return_value=module.dns.rcode.NOERROR),
        answer=[dns.rrset.from_text(OWNER, 30, "IN", "CNAME", existing)],
    )
    with patch.object(module.dns.query, "tcp", side_effect=[collision, read]) as tcp:
        result = run(dry_run=False)
    if existing == ".":
        assert_annotation(result, "already_present")
    else:
        assert "different DNS policy" in result["error"]
    assert tcp.call_args.args[0].question[0].name.to_text() == OWNER


def test_unsigned_responses_and_risky_names_are_rejected(settings):
    with patch.object(module.dns.query, "tcp", return_value=Mock(had_tsig=False)) as tcp:
        assert "unsigned response" in run(dry_run=False)["error"]
        tcp.reset_mock()
        for value in ("*.example.org", "co.uk", "something.policy"):
            assert "error" in run(target=value, dry_run=False)
        tcp.assert_not_called()
