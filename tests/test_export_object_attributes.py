import base64
import json

import pytest

from misp_modules.modules.export_mod import (
    cisco_firesight_manager_ACL_rule_export,
    mass_eql_export,
    nexthinkexport,
    threat_connect_export,
    threatStream_misp_export,
)

FIRESIGHT_CONFIG = {key: "" for key in ("fmc_ip_addr", "fmc_login", "fmc_pass", "domain_id", "acpolicy_id")}
MODULES = [
    (threat_connect_export, {"Default_Source": "MISP"}, "domain"),
    (threatStream_misp_export, {}, "domain"),
    (nexthinkexport, {"Period": "7d"}, "domain"),
    (mass_eql_export, {}, "ip-dst"),
    (cisco_firesight_manager_ACL_rule_export, FIRESIGHT_CONFIG, "ip-dst"),
]
VALUES = {
    "domain": ["event.example", "object.example", "deleted.example", "gone.example"],
    "ip-dst": ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"],
}


def _attribute(kind, value, **fields):
    return {"type": kind, "value": value, "comment": "", "to_ids": True, **fields}


def _export(module, config, event):
    result = module.handler(json.dumps({"data": [event], "config": config}))
    return base64.b64decode(result["data"]).decode()


@pytest.mark.parametrize("module, config, kind", MODULES)
def test_object_attributes_are_exported(module, config, kind):
    in_event, in_object, deleted, in_deleted_object = VALUES[kind]
    attributes = [_attribute(kind, in_event)]
    objects = [
        {
            "name": "domain-ip",
            "deleted": False,
            "Attribute": [_attribute(kind, in_object), _attribute(kind, deleted, deleted=True)],
        },
        {"name": "domain-ip", "deleted": "1", "Attribute": [_attribute(kind, in_deleted_object)]},
    ]
    output = _export(
        module, config, {"Event": {"id": "1", "info": "Test event"}, "Attribute": attributes, "Object": objects}
    )
    assert output.count(in_event) == 1
    assert output.count(in_object) == 1
    assert deleted not in output
    assert in_deleted_object not in output


@pytest.mark.parametrize("module, config, kind", MODULES)
def test_event_with_objects_only(module, config, kind):
    value = VALUES[kind][1]
    event = {"id": "1", "info": "Test event", "Object": [{"name": "domain-ip", "Attribute": [_attribute(kind, value)]}]}
    assert _export(module, config, {"Event": event}).count(value) == 1
