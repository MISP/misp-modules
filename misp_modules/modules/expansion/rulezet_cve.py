import json
import re
from datetime import datetime, timezone
from uuid import UUID, uuid5

import requests
from pymisp import MISPEvent, MISPObject
from pymisp.exceptions import PyMISPError

from . import check_input_attribute

BASE_URL = "https://rulezet.org"
API_URL = f"{BASE_URL}/api/rule/public/search_rules_by_cve"
DEFAULT_LIMIT = 10
MAX_RULES = 50
MAX_RULE_BYTES = 65535
CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE | re.ASCII)
# Each entry identifies the source-link and optional title relations on the built-in template.
RULE_TEMPLATES = {
    "sigma": ("reference", "sigma-rule-name"),
    "suricata": ("ref", None),
    "wazuh": ("reference", None),
    "yara": ("reference", "yara-rule-name"),
}
METADATA_FIELDS = ("author", "description", "license", "source", "version")

mispattributes = {
    "topics": ["Detection rules and queries", "Vulnerabilities and advisories"],
    "input": ["vulnerability"],
    "format": "misp_standard",
    "output": [],
    "objects": ["annotation", "rulezet-metadata", "sigma", "suricata", "wazuh-rule", "yara"],
    "analyst_data": False,
}
moduleconfig = {
    "max_rules": "Maximum unique rules to return (1–50, default 10).",
    "formats": "Optional comma-separated selection of sigma, suricata, wazuh, and yara.",
}
moduleinfo = {
    "version": "2",
    "author": "Alexandre Dulaunoy",
    "name": "Rulezet CVE Rule Lookup",
    "description": "Find defensive Rulezet detection rules for a CVE and make them available to import into MISP.",
    "module-type": ["expansion"],
    "data-source": "external",
    "logo": "rulezet.png",
    "requirements": ["requests", "Access to the public Rulezet API"],
    "features": (
        "Searches one CVE with the public Rulezet API. Imports matching Sigma, Suricata, Wazuh, and YARA rules"
        " as native MISP rule objects, linked to the CVE and accompanied by Rulezet metadata."
        " Sets first_seen and last_seen from the rule's creation and modification dates on Rulezet."
    ),
    "references": [f"{BASE_URL}/api/", "https://github.com/rulezet/rulezet-core/issues/102"],
    "input": "A CVE in a vulnerability attribute.",
    "output": "Native detection-rule and rulezet-metadata objects, plus an annotation of lookup coverage.",
}


class RulezetError(ValueError):
    """An error that can be shown without exposing provider response bodies."""


def _cve(value):
    if isinstance(value, str):
        value = value.strip()
        if len(value) <= 64 and CVE_PATTERN.fullmatch(value):
            return value.upper()


def _config(config):
    if not isinstance(config, dict):
        raise RulezetError("The module configuration must be an object.")
    limit = config.get("max_rules")
    if limit in (None, ""):
        limit = DEFAULT_LIMIT
    elif not re.fullmatch(r"[0-9]{1,2}", str(limit)) or not 1 <= int(limit) <= MAX_RULES:
        raise RulezetError(f"max_rules must be an integer from 1 to {MAX_RULES}.")
    raw_formats = config.get("formats") or ""
    if not isinstance(raw_formats, str):
        raise RulezetError("formats must be a comma-separated list.")
    formats = {item.strip().lower() for item in raw_formats.split(",") if item.strip()}
    if formats - RULE_TEMPLATES.keys():
        raise RulezetError("Supported formats are sigma, suricata, wazuh, and yara.")
    return int(limit), formats or set(RULE_TEMPLATES)


def _lookup(cve):
    try:
        response = requests.get(API_URL, params={"cve_ids": cve}, timeout=(5, 25), allow_redirects=False)
    except requests.RequestException:
        raise RulezetError("The Rulezet request failed or timed out.") from None
    if response.status_code != 200:
        hint = " The API rate limit was reached." if response.status_code == 429 else ""
        raise RulezetError(f"Rulezet returned HTTP {response.status_code}.{hint}")
    try:
        data = response.json()
    except ValueError:
        raise RulezetError("Rulezet returned invalid JSON.") from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise RulezetError("Rulezet returned an invalid CVE search result.")
    return data["results"]


def _matches_cve(value, cve):
    if isinstance(value, str):
        if _cve(value) == cve:
            return True
        try:
            value = json.loads(value)
        except ValueError:
            return False
    return isinstance(value, list) and any(_cve(item) == cve for item in value)


def _select_rules(rows, cve, formats):
    selected, seen_content, seen_ids = [], set(), set()
    for row in rows:
        if not isinstance(row, dict) or not _matches_cve(row.get("cve_id"), cve):
            continue
        kind, content, title = row.get("format"), row.get("to_string"), row.get("title")
        if not isinstance(kind, str) or not isinstance(content, str) or not isinstance(title, str):
            continue
        kind = kind.lower()
        if kind not in formats or row.get("is_code_format") is True:
            continue
        if not title.strip() or not content.strip():
            continue
        if type(row.get("id")) is not int or row["id"] < 1 or not isinstance(row.get("uuid"), str):
            continue
        try:
            if len(content.encode("utf-8")) > MAX_RULE_BYTES:
                continue
            identity = UUID(row["uuid"])
        except ValueError:
            continue
        content_key = (kind, content.strip())
        if identity in seen_ids or content_key in seen_content:
            continue
        seen_ids.add(identity)
        seen_content.add(content_key)
        selected.append((row, kind, identity))
    return selected


def _new_object(name, namespace, label):
    obj = MISPObject(name, strict=True)
    obj.uuid = str(uuid5(namespace, label))
    return obj


def _add_attribute(obj, relation, value, **timestamps):
    obj.add_attribute(
        relation,
        value=value,
        to_ids=False,
        disable_correlation=True,
        uuid=str(uuid5(UUID(obj.uuid), relation)),
        **timestamps,
    )


def _add_reference(obj, target, relationship):
    obj.add_reference(target, relationship, uuid=str(uuid5(UUID(obj.uuid), f"{relationship}:{target}")))


def _rulezet_datetime(value):
    if not isinstance(value, str) or len(value.strip()) < 16:
        return None
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        timestamp = datetime.fromisoformat(value)
        # The CVE endpoint serializes its UTC timestamps without an offset.
        if timestamp.tzinfo is None:
            return timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _import_rule(event, source_uuid, cve, row, kind, identity):
    namespace = uuid5(source_uuid, f"rulezet:{identity}")
    template = "wazuh-rule" if kind == "wazuh" else kind
    rule = _new_object(template, namespace, "rule")
    link_relation, title_relation = RULE_TEMPLATES[kind]
    created = _rulezet_datetime(row.get("creation_date"))
    modified = _rulezet_datetime(row.get("last_modif"))
    timestamps = {}
    if created is not None:
        rule.first_seen = timestamps["first_seen"] = created
    if modified is not None and (created is None or modified >= created):
        rule.last_seen = timestamps["last_seen"] = modified
    _add_attribute(rule, template, row["to_string"], **timestamps)
    _add_attribute(rule, link_relation, f"{BASE_URL}/rule/detail_rule/{row['id']}")
    if title_relation:
        _add_attribute(rule, title_relation, row["title"])
    _add_reference(rule, str(source_uuid), "related-to")
    event.add_object(rule)

    metadata = _new_object("rulezet-metadata", namespace, "metadata")
    _add_attribute(metadata, "uuid", str(identity))
    _add_attribute(metadata, "title", row["title"])
    _add_attribute(metadata, "format", kind)
    _add_attribute(metadata, "cve-id", cve)
    if created is not None:
        _add_attribute(metadata, "creation-date", created)
    if modified is not None:
        _add_attribute(metadata, "last-modif", modified)
    for field in METADATA_FIELDS:
        value = row.get(field)
        if isinstance(value, str) and value.strip():
            _add_attribute(metadata, field, value)
    status = row.get("status")
    if isinstance(status, str) and status.strip():
        metadata.comment = f"Status on Rulezet is {status}."
    _add_reference(metadata, rule.uuid, "describes")
    event.add_object(metadata)


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        attribute = request.get("attribute") if isinstance(request, dict) else None
        if not isinstance(attribute, dict) or not check_input_attribute(attribute) or not attribute["uuid"]:
            raise RulezetError("An attribute containing type, value and uuid is required.")
        if attribute["type"] != "vulnerability":
            raise RulezetError("A vulnerability attribute is required.")
        cve = _cve(attribute["value"])
        if cve is None:
            raise RulezetError("Enter one CVE ID in the vulnerability attribute.")
        source_uuid = UUID(attribute["uuid"])
        limit, formats = _config(request.get("config", {}))
        event = MISPEvent()
        event.add_attribute(**attribute)

        rows = _lookup(cve)
        selected = _select_rules(rows, cve, formats)
        for row, kind, identity in selected[:limit]:
            _import_rule(event, source_uuid, cve, row, kind, identity)
        note = _new_object("annotation", source_uuid, "rulezet:cve-coverage")
        note.comment = "Rulezet CVE lookup"
        _add_attribute(
            note,
            "text",
            f"Rulezet returned {len(rows)} records for {cve}. "
            f"{len(selected)} unique rules matched the selected formats ({', '.join(sorted(formats))}). "
            f"Included {min(len(selected), limit)} of those (limit {limit}).",
        )
        _add_attribute(note, "ref", f"{BASE_URL}/api/")
        _add_reference(note, str(source_uuid), "describes")
        event.add_object(note)

        result = json.loads(event.to_json())
        return {"results": {key: result[key] for key in ("Attribute", "Object")}}
    except RulezetError as exc:
        return {"error": str(exc)}
    except (ValueError, TypeError, AttributeError, PyMISPError):
        return {"error": "Invalid Rulezet expansion request or response."}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
