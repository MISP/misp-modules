"""Dralvia URL Analysis expansion module.

Sends one URL, domain or hostname to Dralvia (dralvia.tech), which visits it, and returns what was observed.

Mapping to MISP:
  - the assessed address becomes a `url` object. When the visit ended on another address, that address is a second `url`
    object and the first one refers to it with "redirects-to". The first object refers to the queried attribute with
    "related-to". Both are existing templates and an existing relationship;
  - verdict, reasons, source and limits are an analyst Note on the first object. MISP versions that do not import the
    analyst data of enrichment results drop the Note without a message, so a one-line summary is also in the `text`
    attribute of the object;
  - no Opinion is written. An Opinion is somebody's agreement with a statement, and a risk score is not that.

Every returned attribute has to_ids off: a legitimate shared host can be part of a redirect chain. The queried attribute
is not returned, so its flags, tags and comments stay as they are. A missing verdict is reported as missing and never as
a low score.

There is no hover support on purpose: Dralvia opens the address, which the site can notice, and a new scan uses quota.
"""

import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from pymisp import MISPEvent, MISPObject

from . import check_input_attribute, checking_error, standard_error_message

misperrors = {"error": "Error"}

mispattributes = {
    "topics": ["Email and phishing", "URLs and web archives"],
    "input": ["domain", "hostname", "url"],
    "format": "misp_standard",
    "output": [],
    "objects": ["url"],
    "analyst_data": True,
}

moduleinfo = {
    "version": "1",
    "author": "Dralvia",
    "description": (
        "Have Dralvia visit a URL, domain or hostname and return where it leads, with the phishing verdict and its"
        " reasons as an analyst note."
    ),
    "module-type": ["expansion"],
    "data-source": "external",
    "name": "Dralvia URL Analysis",
    "requirements": ["A Dralvia API key with the `scan` permission"],
    "features": (
        "The complete value of the attribute, including the path and query of a URL, is sent to Dralvia over HTTPS."
        " Nothing else from the event is sent. Dralvia may open the address, which the site can notice, so do not query"
        " addresses that must stay confidential. The request carries the fixed label `misp-url-expansion`, which shows"
        " in the scan history of the workspace the key belongs to.\n\nThe assessed address comes back as a url object,"
        " and a final address on another URL as a second url object linked with `redirects-to`. The verdict (Safe,"
        " Caution or Avoid), the reasons and the limits of the scan are in an analyst note on the first object, limited"
        " to your own organisation. A one-line summary is also in the text attribute of that object. When Dralvia"
        " reaches no verdict, the note says so and gives the reason; it is never shown as a low score.\n\nNo returned"
        " attribute is flagged for detection. A request normally uses one of the monthly scans of the workspace. The"
        " module never repeats a request on its own."
    ),
    "references": ["https://dralvia.tech", "https://dralvia.tech/docs/api/web2-scanner"],
    "input": "A URL, domain or hostname attribute.",
    "output": "One or two url objects and an analyst note.",
}

moduleconfig = {
    "api_key": (
        "Dralvia workspace API key with the scan permission. Required. Create it at https://app.dralvia.tech under API"
        " keys."
    ),
}

API_URL = "https://api.dralvia.tech/api/tenant/v1/scan"
LABEL = "misp-url-expansion"
# The service answers within 60 seconds.
TIMEOUT = (10, 65)
MAX_REASONS = 10
# The checks a verdict rests on. One of them may be missing in a scan that still has a verdict.
MAIN_CHECKS = {"content": "page content", "redirect": "redirects", "ssl": "certificate", "headers": "response headers"}
UNFINISHED = ("timeout", "dns_failed", "fetch_failed", "blocked_ip")
NO_VERDICT = {
    "timeout": "a check ran out of time, a later scan can succeed",
    "fetch_failed": "the site broke the connection or answered with an error",
    "dns_failed": "the name did not resolve",
    "blocked_ip": "it is an address Dralvia never opens",
    "page_withheld": "the site answered but kept its page from the scanner",
    "shared_address": "many sites share this IP address, so scan the name of the site instead",
}
VERDICTS = {"safe": "Safe", "caution": "Caution", "avoid": "Avoid"}
ORGANISATION_ONLY = 0

_REFUSED = {
    400: "Dralvia cannot scan this value.",
    401: "Dralvia did not accept the API key. Check that it is correct, active and not expired.",
    402: "The monthly scans of this Dralvia workspace are used up.",
    403: "This Dralvia API key is not allowed to scan. It needs the scan permission.",
    429: "Dralvia received too many requests, or the daily scans of this workspace are used up.",
}


class DralviaError(Exception):
    """A failure whose text may be shown to the analyst."""


def _text(value):
    """One line of text. Reasons can hold words of the scanned page, which must not look like lines of the note."""
    return " ".join(value.split()) if isinstance(value, str) else ""


def _retry_hint(response):
    delay = (response.headers or {}).get("Retry-After", "")
    return f" Try again in {int(delay)} seconds." if str(delay).isdigit() else ""


def _scan(value, api_key):
    """One request. The answer of a failed one is never quoted: it could repeat the value or internal details."""
    try:
        response = requests.post(
            API_URL,
            json={"domain": value, "force_scan": False},
            headers={"Authorization": f"Api-Key {api_key}", "X-Actor": LABEL},
            timeout=TIMEOUT,
            allow_redirects=False,
        )
    except requests.Timeout:
        raise DralviaError("Dralvia did not answer in time. There is no verdict. The scan may still count.") from None
    except (requests.RequestException, ValueError):
        raise DralviaError("Dralvia could not be reached. There is no verdict.") from None
    if response.status_code != 200:
        message = _REFUSED.get(response.status_code, "Dralvia is not available at the moment. There is no verdict.")
        raise DralviaError(message + _retry_hint(response))
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if not isinstance(answer, dict) or not ("risk_level" in answer or answer.get("score_unavailable")):
        raise DralviaError("Dralvia sent an answer this module does not understand. There is no verdict.")
    return answer


def _verdict(answer):
    """(verdict, score), or (None, None) when there is no verdict. A verdict needs a name and a number."""
    verdict = VERDICTS.get(_text(answer.get("risk_level")).lower())
    score = answer.get("score")
    is_number = isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 100
    if answer.get("score_unavailable") or not verdict or not is_number:
        return None, None
    return verdict, round(score)


def _summary(answer, observed):
    verdict, score = _verdict(answer)
    if verdict:
        return f"Dralvia verdict: {verdict} (risk score {score} of 100), {observed}."
    code = _text(answer.get("score_unavailable_reason"))
    reason = NO_VERDICT.get(code) or code.replace("_", " ") or "no reason given"
    return f"Dralvia reached no verdict ({reason}), {observed}. This does not mean the address is safe."


def _reasons(answer):
    details = answer.get("flag_details")
    found = [d for d in details if isinstance(d, dict)] if isinstance(details, list) else []
    found = [d for d in found if d.get("kind") == "phishing" and isinstance(d.get("weight"), (int, float))]
    found = sorted((d for d in found if d["weight"] > 0 and _text(d.get("explanation"))), key=lambda d: -d["weight"])
    lines = [f"- {_text(d['explanation'])} ({_text(d.get('flag'))})" for d in found[:MAX_REASONS]]
    if len(found) > MAX_REASONS:
        lines.append(f"- {len(found) - MAX_REASONS} more in the Dralvia scan history.")
    return lines


def _data(answer, check):
    """The details of one check, whatever is missing on the way."""
    found = answer.get("detailed_results")
    for key in (check, "data"):
        found = found.get(key) if isinstance(found, dict) else None
    return found if isinstance(found, dict) else {}


def _unfinished(answer):
    names = []
    for check, name in MAIN_CHECKS.items():
        data = _data(answer, check)
        late = data.get("degraded") or data.get("error_code") == "scanner_deadline_exceeded"
        if late or data.get("network_status") in UNFINISHED:
            names.append(name)
    return names


def _web_address(value):
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value.strip())
        return value.strip() if parts.scheme in ("http", "https") and parts.hostname else None
    except ValueError:
        return None


def _addresses(attribute, answer):
    """The address that was visited and, when different, the one the visit ended on."""
    submitted = _web_address(attribute["value"]) if attribute["type"] == "url" else None
    redirect = _data(answer, "redirect")
    chain = redirect.get("redirect_chain")
    chain = [a for a in map(_web_address, chain) if a] if isinstance(chain, list) else []
    host = attribute["value"].strip().lower().rstrip(".")
    visited = submitted or (chain[0] if chain else f"http://{host}/")
    final = _web_address(redirect.get("final_url")) or (chain[-1] if chain else None)
    return visited, final if final and final.rstrip("/") != visited.rstrip("/") else None


def _note(answer, final, observed):
    lines = [_summary(answer, observed)]
    if final:
        lines += ["", "The visit ended on another address, see the linked url object."]
    reasons = _reasons(answer)
    if reasons:
        lines += ["", "What the scan found:", *reasons]
    if unfinished := _unfinished(answer):
        lines += ["", f"Not finished in this scan: {', '.join(unfinished)}."]
    lines += [
        "",
        (
            "Limits: an automated scan from one place at one moment. The site can show other visitors something else."
            " The risk score is not a confidence value, and a Safe verdict is not proof that the address is harmless."
        ),
        "",
        "Source: Dralvia, https://dralvia.tech",
    ]
    return "\n".join(lines)


def _results(attribute, answer):
    observed = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if answer.get("cached") is True:
        observed = f"from an earlier scan, read on {observed}"
    visited, final = _addresses(attribute, answer)
    event = MISPEvent()

    assessed = MISPObject("url")
    assessed.add_attribute("url", value=visited, to_ids=False)
    assessed.add_attribute("text", value=_summary(answer, observed), to_ids=False)
    assessed.add_reference(attribute["uuid"], "related-to")
    if final:
        destination = MISPObject("url")
        destination.add_attribute("url", value=final, to_ids=False)
        destination.add_attribute(
            "text", value=f"Final address of {visited}, observed by Dralvia, {observed}.", to_ids=False
        )
        assessed.add_reference(destination.uuid, "redirects-to")
    assessed.add_note(_note(answer, final, observed), language="en", authors="Dralvia", distribution=ORGANISATION_ONLY)
    event.add_object(assessed)
    if final:
        event.add_object(destination)
    return {"Object": json.loads(event.to_json())["Object"]}


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    api_key = _text((request.get("config") or {}).get("api_key"))
    if not api_key:
        return {"error": "A Dralvia API key is required. Set it in the settings of this module."}
    attribute = request.get("attribute")
    if not attribute or not check_input_attribute(attribute, requirements=("type", "value", "uuid")):
        return {"error": f"{standard_error_message}, {checking_error}, and a uuid."}
    if attribute["type"] not in mispattributes["input"]:
        return {"error": "Unsupported attribute type."}
    if not isinstance(attribute["value"], str) or not attribute["value"].strip():
        return {"error": "The attribute is empty."}
    try:
        answer = _scan(attribute["value"].strip(), api_key)
    except DralviaError as error:
        return {"error": str(error)}
    return {"results": _results(attribute, answer)}


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
