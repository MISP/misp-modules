"""Add or remove one NXDOMAIN policy in an administrator-configured DNS Response Policy Zone."""

import base64
import json
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import UUID

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.tsigkeyring
import dns.update
from publicsuffixlist import PublicSuffixList
from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "dns_rpz_update"
REFERENCE = "https://www.rfc-editor.org/rfc/rfc2136"
returns = "data"
moduleconfig = {
    "params": {
        "operation": {"type": "string", "description": "block or unblock"},
        "value": {"type": "string", "description": "Exact domain or fully qualified hostname"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "DNS RPZ Update",
    "description": "Add or remove one NXDOMAIN policy in an administrator-configured DNS Response Policy Zone.",
    "module-type": ["action"],
    "requirements": ["dnspython", "pymisp", "A TSIG key for the configured response policy zone"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "DNS RPZ Update"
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


_PSL = PublicSuffixList()
_TTL = 30
_NON_QNAME_TRIGGERS = {"rpz-client-ip", "rpz-ip", "rpz-nsdname", "rpz-nsip"}


def _plan(params):
    operation, value = params.get("operation"), params.get("value")
    if operation not in ("block", "unblock") or not isinstance(value, str):
        raise ResponseError("Choose block or unblock and specify one fully qualified hostname.")
    host = _hostname(value)
    if host.rsplit(".", 1)[-1] in _NON_QNAME_TRIGGERS:
        raise ResponseError("RPZ trigger suffixes are reserved. Specify an exact hostname.")
    if not _PSL.privatesuffix(host):
        raise ResponseError("Specify a hostname below a public suffix.")
    return operation, host


def _exchange(message, server, port):
    try:
        response = dns.query.tcp(message, server, port=port, timeout=8)
    except (dns.exception.DNSException, OSError) as exc:
        raise ResponseError("The DNS primary did not confirm the request. Check the zone before retrying.") from exc
    if not response.had_tsig:
        raise ResponseError("The DNS primary returned an unsigned response.")
    return response


def _configured_name(key):
    value = os.getenv(key, "")
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,253}", value):
        raise ResponseError(f"Set {key} to a valid DNS name.")
    return dns.name.from_text(value)


def _is_nxdomain_policy(owner, keyring, keyname, algorithm, server, port):
    query = dns.message.make_query(owner, dns.rdatatype.CNAME, flags=0)
    query.use_tsig(keyring, keyname=keyname, algorithm=algorithm)
    result = _exchange(query, server, port)
    return (
        bool(result.flags & dns.flags.AA)
        and result.rcode() == dns.rcode.NOERROR
        and any(
            rrset.name == owner
            and rrset.rdtype == dns.rdatatype.CNAME
            and len(rrset) == 1
            and all(rdata.target == dns.name.root for rdata in rrset)
            for rrset in result.answer
        )
    )


def _apply(operation, target):
    host = os.getenv("DNS_RPZ_SERVER", "")
    if "%" in host:
        raise ResponseError("Configure an unscoped DNS primary IP address.")
    server = str(ip_address(host))
    port = os.getenv("DNS_RPZ_PORT", "53")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ResponseError("Set DNS_RPZ_PORT to a TCP port from 1 to 65535.")
    port = int(port)
    zone = _configured_name("DNS_RPZ_ZONE")
    keyname = _configured_name("DNS_RPZ_TSIG_NAME")
    secret = os.getenv("DNS_RPZ_TSIG_SECRET", "")
    if not 1 <= len(secret) <= 4096 or not base64.b64decode(secret, validate=True):
        raise ResponseError("Set DNS_RPZ_TSIG_SECRET to the base64 TSIG key.")
    algorithm = {"hmac-sha256": dns.tsig.HMAC_SHA256, "hmac-sha512": dns.tsig.HMAC_SHA512}.get(
        os.getenv("DNS_RPZ_TSIG_ALGORITHM", "hmac-sha256").lower()
    )
    if algorithm is None:
        raise ResponseError("Choose hmac-sha256 or hmac-sha512 for the DNS-RPZ TSIG key.")
    if dns.name.from_text(target).is_subdomain(zone):
        raise ResponseError("Specify the original queried hostname outside the RPZ zone.")
    owner = dns.name.from_text(target, origin=None).concatenate(zone)
    keyring = dns.tsigkeyring.from_text({keyname.to_text(): secret})
    update = dns.update.Update(zone, keyring=keyring, keyname=keyname, keyalgorithm=algorithm)
    if operation == "block":
        update.absent(owner)
        update.add(owner, _TTL, "CNAME", ".")
    else:
        update.delete(owner, "CNAME", ".")
    result = _exchange(update, server, port)
    code = result.rcode()
    if code == dns.rcode.YXDOMAIN and operation == "block":
        if _is_nxdomain_policy(owner, keyring, keyname, algorithm, server, port):
            return {"status": "already_present", "zone": zone.to_text()}
        raise ResponseError("A different DNS policy already uses this owner name. Review the zone before retrying.")
    if code != dns.rcode.NOERROR:
        raise ResponseError(f"The DNS primary returned {dns.rcode.to_text(code)}. Check the zone before retrying.")
    return {"status": "blocked" if operation == "block" else "removal_acknowledged", "zone": zone.to_text()}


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
        if isinstance(event, dict):
            event = event.get("Event", event)
        if not isinstance(event, dict) or event.get("deleted") in (True, "1", "true"):
            raise ResponseError("Select one active MISP event.")
        event_uuid = str(UUID(event["uuid"]))
        mode = params.get("dry_run")
        mode = "true" if mode in (None, "") else str(mode).strip().lower()
        if mode not in ("true", "false"):
            raise ResponseError("dry_run must be true or false.")
        operation, target = _plan(params)
        result = {"dry_run": mode == "true", "event_uuid": event_uuid, "operation": operation, "target": target}
        if mode == "false":
            outcome = _apply(operation, target)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except (ValueError, KeyError, TypeError, AttributeError, dns.exception.DNSException):
        return {"error": "Invalid DNS-RPZ request, configuration or response. Check the console before retrying."}


def introspection():
    return {
        "topics": ["Blocklists and reputation", "DNS and passive DNS", "Firewalls and access control"],
        "config": moduleconfig,
    }


def version():
    return dict(moduleinfo, config=moduleconfig)
