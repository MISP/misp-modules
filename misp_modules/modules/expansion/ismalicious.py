import base64
import binascii
import json

import requests
from pymisp import MISPEvent

from . import check_input_attribute, standard_error_message

misperrors = {"error": "Error"}
mispattributes = {
    "topics": ["Blocklists and reputation"],
    "input": ["ip-src", "ip-dst", "hostname", "domain", "url", "domain|ip"],
    "format": "misp_standard",
    "output": ["text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.3",
    "author": "isMalicious",
    "description": "Query isMalicious for IP, domain, hostname, and URL reputation.",
    "module-type": ["expansion", "hover"],
    "name": "isMalicious Lookup",
    "logo": "ismalicious.png",
    "requirements": [
        "An isMalicious API key (free accounts are available): the X-API-KEY value, Base64 of apiKey:apiSecret,"
        " shown under API credentials on the isMalicious account page. Or the API key alone in api_key, with its"
        " secret in api_secret."
    ],
    "features": (
        "The module takes an IP, domain, hostname or URL attribute (the domain side of a domain|ip) and queries GET"
        " /check on the isMalicious API. It returns a text summary that starts with the action the API recommends"
        " (block, escalate, review, monitor or allow) and the risk level, followed by the scanner malicious flag, risk"
        " score, categories and source count. The malicious flag alone is not the verdict: for an IP it is only set"
        " when scanners flag it. Only threat listings are counted: listings that describe what an indicator is (cloud"
        " and CDN ranges, Tor exits, DoH resolvers, ad lists, allowlists) are left out of the categories and of the"
        " source count. Hover and expansion share the same handler. The queried indicator is sent over TLS; nothing"
        " else leaves the MISP instance besides the configured API key."
    ),
    "references": ["https://ismalicious.com/integrations/misp", "https://ismalicious.com/api-docs"],
    "input": "An IP address, domain, hostname or URL.",
    "output": "Text attributes with the isMalicious reputation summary.",
}
moduleconfig = ["api_key", "api_secret", "api_url"]

DEFAULT_API_URL = "https://api.ismalicious.com"
# Identifies the module (and its version) to the API instead of a generic client string.
USER_AGENT = f"ismalicious-misp/{moduleinfo['version']} (+https://ismalicious.com)"

KEY_WITHOUT_SECRET = (
    "api_key looks like an isMalicious API key without its secret: paste the X-API-KEY value from your"
    " isMalicious account page, or fill api_secret."
)


def _decoded_pair(value):
    """The (key, secret) a standard Base64 value encodes, or None."""
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    key, sep, secret = decoded.partition(":")
    if sep and key.strip() and secret.strip():
        return key, secret
    return None


def _build_credential(api_key, api_secret=""):
    """The X-API-KEY value, Base64 of apiKey:apiSecret, from the module config.

    api_key is either that value as shown on the isMalicious account page, or the API key alone with its
    secret in api_secret. A key:secret pair typed in clear in api_key is encoded too. Raises ValueError for
    an API key without its secret: the API refuses it on every call.
    """
    if _decoded_pair(api_key):
        return api_key
    if api_secret:
        if ":" in api_key:
            raise ValueError("api_key must be the isMalicious API key alone when api_secret is set.")
        pair = f"{api_key}:{api_secret}"
    else:
        key, sep, secret = api_key.partition(":")
        if not (sep and key.strip() and secret.strip()):
            raise ValueError(KEY_WITHOUT_SECRET)
        pair = api_key
    return base64.b64encode(pair.encode("utf-8")).decode("ascii")


def _refusal_message(response):
    """The API's own explanation of a refusal (the "message" of its JSON body), or None."""
    try:
        body = response.json()
    except ValueError:
        return None
    message = body.get("message") if isinstance(body, dict) else None
    return message.strip() if isinstance(message, str) and message.strip() else None


def _query_from_attribute(attribute):
    value = str(attribute.get("value", "")).strip()
    if attribute.get("type") == "domain|ip" and "|" in value:
        return value.split("|", 1)[0]
    return value


def _risk_score(payload):
    raw = payload.get("riskScore")
    if isinstance(raw, dict):
        score = raw.get("score")
        return int(score) if score is not None else None
    if isinstance(raw, (int, float)):
        return int(raw)
    return None


def _recommended_action(payload):
    # The API's decision for the indicator: block, escalate, review, monitor or allow. The `malicious` flag
    # alone is not the verdict: for an IP it is only set when scanners flag it, so a high-risk IP listed by
    # many blocklists can carry malicious=false.
    evidence = payload.get("evidence")
    action = evidence.get("recommendedAction") if isinstance(evidence, dict) else None
    return action if isinstance(action, str) and action else None


def _risk_level(payload):
    raw = payload.get("riskScore")
    level = raw.get("level") if isinstance(raw, dict) else None
    return level if isinstance(level, str) and level else None


def _is_threat_source(source):
    # Each listing in `sources` may carry a threatClass: "threat" (the default when absent),
    # "infrastructure" (cloud ranges, Tor exits, DoH resolvers), "policy" (ads, tracking) or
    # "allowlist". Only threat listings say that an indicator was seen doing something malicious.
    if not isinstance(source, dict):
        return True
    return source.get("threatClass") in (None, "", "threat")


def _threat_sources(payload):
    sources = payload.get("sources") or []
    if not isinstance(sources, list):
        return []
    return [source for source in sources if _is_threat_source(source)]


def _categories(payload):
    # The /check response has no top-level categories for IPs, domains and URLs: they are carried by
    # each listing. Fall back to the primary classification when no threat listing names one.
    categories = []
    for source in _threat_sources(payload):
        if not isinstance(source, dict):
            continue
        for value in [source.get("category"), *(source.get("categories") or [])]:
            if value and value not in categories:
                categories.append(value)
    if categories:
        return categories
    classification = payload.get("classification") or {}
    return classification.get("primary")


def _source_count(payload):
    return len(_threat_sources(payload))


class IsMaliciousParser:
    def __init__(self):
        self.misp_event = MISPEvent()

    def parse(self, payload):
        malicious = bool(payload.get("malicious"))
        score = _risk_score(payload)
        categories = _categories(payload)
        source_count = _source_count(payload)
        action = _recommended_action(payload)
        level = _risk_level(payload)
        summary = (
            f"action={action or 'n/a'} risk={level or 'n/a'} "
            f"malicious={malicious} score={score if score is not None else 'n/a'} "
            f"categories={categories} sources={source_count}"
        )
        self.misp_event.add_attribute(
            type="text",
            value=summary,
            comment="isMalicious reputation summary",
            disable_correlation=True,
        )

    def get_results(self):
        event = json.loads(self.misp_event.to_json())
        results = {key: event[key] for key in ("Attribute",) if event.get(key)}
        if not results:
            return {"error": "No results from isMalicious for this attribute."}
        return {"results": results}


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    if not request.get("attribute") or not check_input_attribute(request["attribute"]):
        return {"error": f"{standard_error_message}, which should contain at least a type, a value and an UUID."}

    attribute = request["attribute"]
    if attribute.get("type") not in mispattributes["input"]:
        return {"error": "Unsupported attribute type."}

    config = request.get("config") or {}
    api_key = str(config.get("api_key") or "").strip()
    if not api_key:
        return {"error": "An isMalicious API key is required (set api_key in the module config)."}
    try:
        credential = _build_credential(api_key, str(config.get("api_secret") or "").strip())
    except ValueError as error:
        return {"error": str(error)}

    query = _query_from_attribute(attribute)
    if not query:
        return {"error": "The provided attribute value is empty."}

    api_url = str(config.get("api_url") or DEFAULT_API_URL).rstrip("/")
    try:
        # Redirects are not followed: requests would resend the X-API-KEY header to the new location.
        response = requests.get(
            f"{api_url}/check",
            params={"query": query, "enrichment": "standard"},
            headers={"User-Agent": USER_AGENT, "X-API-KEY": credential, "Accept": "application/json"},
            timeout=30,
            allow_redirects=False,
        )
        if 300 <= response.status_code < 400:
            return {"error": "isMalicious API answered with a redirect; check that api_url is the HTTPS API URL."}
        response.raise_for_status()
        payload = response.json()
    except requests.exceptions.HTTPError as http_error:
        status = http_error.response.status_code if http_error.response is not None else "unknown"
        if status == 401:
            # The API says what is wrong with the credential, without echoing it.
            message = _refusal_message(http_error.response)
            if message:
                return {"error": f"isMalicious API rejected the API key (HTTP 401): {message}"}
            return {"error": "isMalicious API rejected the API key (HTTP 401)."}
        if status == 429:
            return {"error": "isMalicious API rate limit or quota exceeded (HTTP 429)."}
        return {"error": f"isMalicious API returned HTTP status {status}."}
    except requests.exceptions.RequestException as request_error:
        return {"error": f"isMalicious API request failed: {request_error}."}
    except ValueError:
        return {"error": "isMalicious API returned an invalid JSON response."}

    parser = IsMaliciousParser()
    parser.parse(payload)
    return parser.get_results()


def introspection():
    return mispattributes


def version():
    moduleinfo["config"] = moduleconfig
    return moduleinfo
