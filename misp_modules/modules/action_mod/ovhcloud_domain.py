"""Check available domain offers or configure a web redirect on an approved OVHcloud zone."""

import json
import os
import re
from datetime import datetime, timezone
from math import isfinite
from urllib.parse import urlsplit
from uuid import UUID

from pymisp import MISPObject

from misp_modules.lib.network_acl import _hostname
from misp_modules.lib.observation_times import set_observation_window

RESULT_KEY = "ovhcloud_domain"
REFERENCE = "https://eu.api.ovh.com/console/?branch=v1"
returns = "data"
moduleconfig = {
    "params": {
        "domain": {"type": "string", "description": "Exact domain name"},
        "operation": {"type": "string", "description": "availability, quote or redirect"},
        "dry_run": {"type": "string", "description": "true previews locally, false calls the API", "value": "true"},
    },
    "blocking": True,
    "support_filters": False,
    "expect_misp_core_format": True,
}
moduleinfo = {
    "version": "1.0",
    "author": "MISP Project",
    "name": "OVHcloud Domain Response",
    "description": "Check available domain offers or configure a web redirect on an approved OVHcloud zone.",
    "module-type": ["action"],
    "requirements": ["pymisp", "ovh SDK and OVHcloud credentials on the module server"],
    "references": [REFERENCE],
    "input": "One active MISP event and the workflow parameters for the selected operation.",
    "output": "A local dry run or a dated MISP annotation and the vendor outcome in workflow data.",
}


class ResponseError(ValueError):
    pass


def _secret(name):
    value = os.getenv(name, "")
    if not re.fullmatch(r"[!-~]{1,8192}", value):
        raise ResponseError(f"Set {name} on the module server.")
    return value


def _annotation(event_uuid, target, operation, outcome):
    obj = MISPObject("annotation", standalone=False)
    obj.comment = "OVHcloud Domain Response"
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


def _plan(params):
    domain = _hostname(str(params.get("domain", "")).strip())
    operation = str(params.get("operation", "")).strip().lower()
    if operation not in {"availability", "quote", "redirect"}:
        raise ResponseError("operation must be availability, quote or redirect.")
    return operation, domain


def _client():
    endpoint = os.getenv("OVHCLOUD_ENDPOINT", "ovh-eu")
    if endpoint not in {"ovh-eu", "ovh-ca", "ovh-us"}:
        raise ResponseError("OVHCLOUD_ENDPOINT must be ovh-eu, ovh-ca or ovh-us.")
    try:
        import ovh
    except ImportError:
        raise ResponseError("Install the ovh Python SDK on the module server.") from None
    return (
        ovh.Client(
            endpoint=endpoint,
            timeout=(5, 30),
            application_key=_secret("OVHCLOUD_APPLICATION_KEY"),
            application_secret=_secret("OVHCLOUD_APPLICATION_SECRET"),
            consumer_key=_secret("OVHCLOUD_CONSUMER_KEY"),
        ),
        ovh.exceptions.APIError,
    )


def _domain_offers(client, operation, target):
    subsidiary = os.getenv("OVHCLOUD_SUBSIDIARY", "FR")
    if not re.fullmatch(r"[A-Z]{2}", subsidiary):
        raise ResponseError("OVHCLOUD_SUBSIDIARY must be an OVHcloud subsidiary code.")
    cart = client.post("/order/cart", description="MISP domain availability lookup", ovhSubsidiary=subsidiary)
    cart_id = cart.get("cartId")
    if not isinstance(cart_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", cart_id):
        raise ResponseError("OVHcloud did not return an availability cart ID.")
    offers = client.get(f"/order/cart/{cart_id}/domain", domain=target)
    if not isinstance(offers, list) or any(not isinstance(offer, dict) for offer in offers):
        raise ResponseError("OVHcloud returned an invalid domain availability response.")
    available = [offer for offer in offers if offer.get("action") == "create" and offer.get("orderable") is True]
    if operation == "availability" or not available:
        return {"status": "available" if available else "unavailable", "orderable_offer_count": len(available)}
    if len(available) != 1 or "P1Y" not in available[0].get("duration", []):
        raise ResponseError("OVHcloud did not return one unambiguous one-year registration offer.")
    offer = available[0]
    plan, mode = offer.get("planCode"), offer.get("pricingMode")
    if any(not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value) for value in (plan, mode)):
        raise ResponseError("OVHcloud returned an invalid domain registration offer.")
    item = client.post(
        f"/order/cart/{cart_id}/domain",
        domain=target,
        duration="P1Y",
        quantity=1,
        planCode=plan,
        pricingMode=mode,
    )
    price = next((entry.get("price") for entry in item.get("prices", []) if entry.get("label") == "TOTAL"), None)
    if not isinstance(price, dict):
        raise ResponseError("OVHcloud did not return the quoted price.")
    amount, currency = price.get("value"), price.get("currencyCode")
    if (
        type(amount) not in (int, float)
        or not isfinite(amount)
        or amount < 0
        or not re.fullmatch(r"[A-Z]{3}", str(currency))
    ):
        raise ResponseError("OVHcloud returned an invalid quoted price.")
    return {"status": "quoted", "cart_id": cart_id, "total": amount, "currency": currency}


def _redirect(client, target):
    zone = os.getenv("OVHCLOUD_REDIRECT_ZONE", "")
    if not zone or _hostname(zone) != target:
        raise ResponseError("The domain must match the administrator-approved OVHCLOUD_REDIRECT_ZONE.")
    destination = os.getenv("OVHCLOUD_REDIRECT_TARGET", "")
    parsed = urlsplit(destination)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
        or parsed.port == 0
        or len(destination) > 2048
        or any(ord(char) <= 32 or ord(char) == 127 or char in "\\<>" for char in destination)
    ):
        raise ResponseError("Set OVHCLOUD_REDIRECT_TARGET to an HTTPS destination.")
    route = f"/domain/zone/{target}"
    # Read both records before changing either. Retrying then converges on the configured redirect.
    records = {}
    for subdomain in ("", "www"):
        ids = client.get(f"{route}/redirection", subDomain=subdomain)
        if not isinstance(ids, list) or len(ids) > 1 or any(type(entry) is not int or entry < 1 for entry in ids):
            raise ResponseError("OVHcloud returned ambiguous redirection records.")
        records[subdomain] = ids[0] if ids else None
    for subdomain, record_id in records.items():
        fields = {"subDomain": subdomain, "target": destination, "type": "visiblePermanent"}
        if record_id is None:
            client.post(f"{route}/redirection", **fields)
        else:
            client.put(f"{route}/redirection/{record_id}", **fields)
    client.post(f"{route}/refresh")
    return {"status": "redirect_configured", "host_count": len(records)}


def _apply(operation, target):
    client, api_error = _client()
    try:
        return _redirect(client, target) if operation == "redirect" else _domain_offers(client, operation, target)
    except (api_error, OSError):
        raise ResponseError(
            "OVHcloud did not confirm the action. Inspect the cart or DNS zone before retrying."
        ) from None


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
        operation, target = _plan(params)
        result = {"dry_run": mode == "true", "event_uuid": event_uuid, "operation": operation, "target": target}
        if mode == "false":
            outcome = _apply(operation, target)
            result.update(outcome)
            result["Object"] = [_annotation(event_uuid, target, operation, outcome)]
        return {"result_key": RESULT_KEY, "data": result}
    except ResponseError as exc:
        return {"error": str(exc)}
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"error": "Invalid OVHcloud request, configuration or response. Check the console before retrying."}


def introspection():
    return {"config": moduleconfig}


def version():
    return dict(moduleinfo, config=moduleconfig)
