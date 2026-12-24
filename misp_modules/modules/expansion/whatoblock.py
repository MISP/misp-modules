# Copyright 2026 whatoblock.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""whatoblock IP Intelligence expansion module for MISP.

Looks up ip-src and ip-dst attributes, also with a port, and tags them with the verdict of the whatoblock
IP Intelligence API. The module answers in the simplified result format: the row for the enriched attribute
carries the current tags and lists every other tag this module manages under remove_tags, so enriching an
attribute again replaces its earlier verdict instead of adding to it.
"""

import hashlib
import ipaddress
import json
import threading
import time
import uuid
from datetime import datetime, timezone

import requests

mispattributes = {
    "topics": ["Blocklists and reputation", "Threat intelligence lookups"],
    "input": ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port"],
    "output": ["link", "text"],
    "objects": [],
    "analyst_data": False,
}
moduleinfo = {
    "version": "1.2.1",
    "author": "whatoblock",
    "description": "Tag IP addresses with the verdict and reasons of the whatoblock IP Intelligence API.",
    "module-type": ["expansion"],
    "name": "whatoblock IP Intelligence",
    "logo": "whatoblock.png",
    "requirements": ["requests", "A whatoblock API key"],
    "features": (
        "Looks up the address of an ip-src, ip-dst, ip-src|port or ip-dst|port attribute and tags it with one"
        " whatoblock:verdict tag (malicious, suspicious, known_service or not_seen) and whatoblock:reason tags."
        ' With taxonomy_tags set to true it also adds ioc:artifact-state="malicious", false-positive:risk="high"'
        " and RSIT and Tor tags for what the address did. Enriching again removes the tags the new answer no"
        " longer gives (MISP 2.5.53 or later, with the tagger permission). A text attribute holds the verdict and"
        " the reasons, with valid_until in its comment, and a link attribute points to the evidence. to_ids is"
        " never changed: MISP ignores it in enrichment results. A failed lookup returns an error and leaves the"
        " attribute as it was."
        " Enable the whatoblock taxonomy so that users with only the tagger permission can use its tags."
    ),
    "references": ["https://whatoblock.com/documentation/ip-lookup-api"],
    "input": "An ip-src, ip-dst, ip-src|port or ip-dst|port attribute.",
    "output": "Tags on the enriched attribute, a text attribute with the verdict and reasons, a link to the evidence.",
    "data-source": "external",
}
moduleconfig = {
    # With redacted, MISP shows the saved key as ***** and its settings API does not return it.
    "api_key": {
        "description": "Your whatoblock API key, from your profile on whatoblock.com. Required.",
        "redacted": True,
    },
    "taxonomy_tags": (
        "true or false (default: false). When true, the module also adds ioc, rsit, tor and false-positive tags."
        " Enriching again then removes the 9 tags of those taxonomies that the module sets when the new answer"
        " does not give them, also when an analyst added them."
    ),
}

API_URL = "https://api.whatoblock.com/v1/ip/"
USER_AGENT = "whatoblock-misp/" + moduleinfo["version"]
# MISP sends the module timeout with each query. 10 seconds is MISP's default, for a query without one.
DEFAULT_TIMEOUT = 10
# The module answers this many seconds before that timeout, so MISP shows its error instead of a bare timeout.
TIMEOUT_MARGIN = 1
MIN_TIMEOUT = 1
CONNECT_TIMEOUT = 3.05
MAX_RESPONSE_BYTES = 1024 * 1024
TIMEOUT_ERROR = "whatoblock API did not answer in time"
MALFORMED_ERROR = "whatoblock API sent a malformed answer"
MAX_RETRY_AFTER = 60
# After these answers the key is not sent again for a while (seconds): repeated refused keys can block the client
# address for a while, and the Enrich event job asks once per attribute. quota_exhausted, and rate_limited with a
# longer Retry-After than MAX_RETRY_AFTER (the hourly limit), are held for that long, at most 15 minutes, so a raised
# limit is picked up soon.
HOLD_SECONDS = {"unauthorized": 300, "quota_exhausted": 900, "rate_limited": 900}
# sha256 of a key -> (time.monotonic() until which no request is sent, the error the API gave)
held_keys = {}
RETRY_CODES = ("rate_limited", "unavailable")

VERDICTS = ("malicious", "suspicious", "known_service", "not_seen")
# Every reason code the API documents. Codes added later are left out of the tags, as the API asks.
REASONS = (
    "malicious_earlier",
    "shared_egress",
    "c2_server",
    "c2_download",
    "malicious_behaviour",
    "scanning_broad",
    "ddos_l7",
    "exploit_attempt",
    "scanning",
    "oast_callback",
    "residential_proxy",
    "open_proxy",
    "datacenter_proxy",
    "tor_exit",
    "scanning_udp",
    "spoofable_only",
    "known_scanner",
    "ai_crawler",
    "web_crawler",
    "shared_front_end",
    "allowlisted",
    "not_globally_routable",
)
# A known service also lists what we saw it do, so only the reasons that make it one are tagged.
KNOWN_SERVICE_REASONS = {"known_scanner", "ai_crawler", "web_crawler", "shared_front_end", "allowlisted"}

MALICIOUS_TAG = 'ioc:artifact-state="malicious"'
KNOWN_SERVICE_TAG = 'false-positive:risk="high"'
BRUTE_FORCE_TAG = 'rsit:intrusion-attempts="brute-force"'
BRUTE_FORCE_BEHAVIOUR = {"login_bruteforce", "login_slow_bruteforce", "user_enumeration"}
REASON_TAXONOMY = {
    "c2_server": 'rsit:malicious-code="c2-server"',
    "c2_download": 'rsit:malicious-code="infected-system"',
    "malicious_behaviour": 'rsit:intrusion-attempts="exploit"',
    "exploit_attempt": 'rsit:intrusion-attempts="exploit"',
    "ddos_l7": 'rsit:availability="ddos"',
    "scanning_broad": 'rsit:information-gathering="scanner"',
    "scanning": 'rsit:information-gathering="scanner"',
    "tor_exit": 'tor:tor-relay-type="exit-relay"',
}


def verdict_tag(verdict):
    return f'whatoblock:verdict="{verdict}"'


def reason_tag(reason):
    return f'whatoblock:reason="{reason}"'


WHATOBLOCK_TAGS = {*(verdict_tag(v) for v in VERDICTS), *(reason_tag(r) for r in REASONS)}
TAXONOMY_TAGS = {MALICIOUS_TAG, KNOWN_SERVICE_TAG, BRUTE_FORCE_TAG, *REASON_TAXONOMY.values()}
TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("", "0", "false", "no", "off")


class NotChecked(Exception):
    """The lookup failed, so the address was not checked."""


def lookup(ip, api_key, budget):
    """Return the API answer for one address.

    A dropped connection, a rate limit or a busy moment is tried once more when the wait fits in the budget.
    Both tries carry the same Idempotency-Key, so the API counts the lookup once.
    """
    deadline = time.monotonic() + budget
    digest = hashlib.sha256(api_key.encode()).hexdigest()
    until, error = held_keys.get(digest, (0, ""))
    if until > time.monotonic():
        raise NotChecked(f"{error} (answer to an earlier lookup with this key, no request sent)")
    headers = {
        "X-API-Key": api_key,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
        "Idempotency-Key": uuid.uuid4().hex,
    }
    retried = False
    while True:
        timeout = max(deadline - time.monotonic(), MIN_TIMEOUT)
        try:
            # No redirects: requests would send the X-API-Key header along to the new location.
            with requests.get(
                API_URL + ip,
                headers=headers,
                timeout=(min(CONNECT_TIMEOUT, timeout), timeout),
                allow_redirects=False,
                stream=True,
            ) as response:
                status = response.status_code
                if 300 <= status < 400:
                    raise NotChecked(f"whatoblock API {status}: redirect not followed")
                content = read_body(response, deadline)
        except requests.Timeout:
            raise NotChecked(TIMEOUT_ERROR) from None
        except requests.RequestException as exc:
            if retried or deadline - time.monotonic() < MIN_TIMEOUT:
                raise NotChecked(f"whatoblock API not reachable ({type(exc).__name__})") from None
            retried = True
            continue
        try:
            body = json.loads(content)
        except (ValueError, RecursionError):
            # RecursionError: JSON nested too deep to read.
            if status == 200:
                raise NotChecked(MALFORMED_ERROR) from None
            body = None
        if status == 200:
            return checked(body)
        body = body if isinstance(body, dict) else {}
        code = body.get("code") or default_code(status)
        wait = retry_after(response)
        fits = wait <= MAX_RETRY_AFTER and wait < deadline - time.monotonic() - MIN_TIMEOUT
        # A 5xx without Retry-After (502, 504, a CDN error page) asks for a backoff far longer than the module has.
        timed = status < 500 or "Retry-After" in response.headers
        if not retried and code in RETRY_CODES and fits and timed:
            retried = True
            time.sleep(wait)
            continue
        error = f"whatoblock API {status} {code}".rstrip()
        message = str(body.get("message") or "")[:200]
        error += f": {message}" if message else ""
        if status == 401:
            held_keys[digest] = (time.monotonic() + HOLD_SECONDS["unauthorized"], error)
        elif status == 429 and (code == "quota_exhausted" or (code == "rate_limited" and wait > MAX_RETRY_AFTER)):
            held_keys[digest] = (time.monotonic() + min(max(wait, 1), HOLD_SECONDS[code]), error)
        raise NotChecked(error)


def read_body(response, deadline):
    """The response body, at most MAX_RESPONSE_BYTES, read before the deadline."""
    try:
        if int(response.headers.get("Content-Length") or 0) > MAX_RESPONSE_BYTES:
            raise NotChecked("whatoblock API sent an answer larger than 1 MiB")
    except ValueError:
        pass
    content = bytearray()
    for chunk in response.iter_content(chunk_size=65536):
        content += chunk
        if len(content) > MAX_RESPONSE_BYTES:
            raise NotChecked("whatoblock API sent an answer larger than 1 MiB")
        if time.monotonic() > deadline:
            raise NotChecked(TIMEOUT_ERROR)
    return bytes(content)


def is_text_list(value):
    return value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value))


def checked(answer):
    """The answer, if it has a verdict and the fields the module reads have the documented types."""
    if not isinstance(answer, dict) or answer.get("verdict") not in VERDICTS:
        raise NotChecked("whatoblock API sent an answer without a verdict")
    if not (is_text_list(answer.get("reasons")) and is_text_list(answer.get("earlier_reasons"))):
        raise NotChecked(MALFORMED_ERROR)
    if not all(isinstance(answer.get(f), (str, type(None))) for f in ("valid_until", "evidence_url")):
        raise NotChecked(MALFORMED_ERROR)
    if not isinstance(answer.get("tags"), (list, type(None))):
        raise NotChecked(MALFORMED_ERROR)
    return answer


def lookup_in_time(ip, api_key, budget):
    """Run lookup() and give up when it has not finished within the budget.

    requests limits the connect and each read of a request on their own, not the whole request, and name
    resolution not at all. The lookup therefore runs in its own thread, so the module answers within the budget
    whatever the network does. A lookup given up on ends by its own timeouts and makes no further request.
    """
    outcome = {}

    def work():
        try:
            outcome["answer"] = lookup(ip, api_key, budget)
        except Exception as exc:  # handed to the caller below
            outcome["error"] = exc

    worker = threading.Thread(target=work, name="whatoblock-lookup", daemon=True)
    worker.start()
    worker.join(budget)
    if worker.is_alive():
        raise NotChecked(TIMEOUT_ERROR)
    if "error" in outcome:
        raise outcome["error"]
    return outcome["answer"]


def default_code(status):
    """The code for a refusal without a JSON body, such as one from a proxy or CDN on the way."""
    if status == 429:
        return "rate_limited"
    if status >= 500:
        return "unavailable"
    return ""


def retry_after(response):
    try:
        return max(int(response.headers.get("Retry-After", "1")), 0)
    except ValueError:
        return MAX_RETRY_AFTER + 1


def tags_for(answer, taxonomy_tags):
    """The tags for an answer. Every answer gets exactly one whatoblock:verdict tag, not_seen included."""
    verdict = answer["verdict"]
    reasons = [r for r in answer.get("reasons") or [] if r in REASONS]
    if verdict == "known_service":
        reasons = [r for r in reasons if r in KNOWN_SERVICE_REASONS]
    # A not_seen answer has no reason, or not_globally_routable for a private or reserved address.
    tags = [verdict_tag(verdict), *(reason_tag(r) for r in reasons)]
    if not taxonomy_tags:
        return tags
    if verdict == "known_service":
        tags.append(KNOWN_SERVICE_TAG)
    if verdict == "malicious":
        tags.append(MALICIOUS_TAG)
    if verdict in ("malicious", "suspicious"):
        tags.extend(REASON_TAXONOMY[r] for r in reasons if r in REASON_TAXONOMY)
        names = (t.get("name") for t in answer.get("tags") or [] if isinstance(t, dict))
        behaviour = {name for name in names if isinstance(name, str)}
        if behaviour & BRUTE_FORCE_BEHAVIOUR:
            tags.append(BRUTE_FORCE_TAG)
    return list(dict.fromkeys(tags))


def utc_now():
    return datetime.now(timezone.utc)


def still_valid(valid_until):
    """Whether valid_until (ISO 8601 with a zone) lies ahead. An answer is served until the next snapshot, so it can
    be past already."""
    try:
        when = datetime.fromisoformat(str(valid_until).replace("Z", "+00:00"))
    except ValueError:
        return False
    return when.tzinfo is not None and when > utc_now()


def summary(ip, answer):
    """The text attribute: only the verdict and the reasons, so a repeat answer is a duplicate MISP skips."""
    text = f"{ip} {answer['verdict']}"
    if answer.get("reasons"):
        text += ": " + ", ".join(answer["reasons"])
    if answer.get("earlier_reasons"):
        text += "; earlier " + ", ".join(answer["earlier_reasons"])
    return text


def build_results(attribute_type, value, ip, answer, taxonomy_tags=False):
    """The result rows for an answer about ip, the address sent to the API."""
    tags = tags_for(answer, taxonomy_tags)
    # Tags of other taxonomies are only taken off when this module is set to add them.
    managed = WHATOBLOCK_TAGS | TAXONOMY_TAGS if taxonomy_tags else WHATOBLOCK_TAGS
    rows = []
    if answer["verdict"] != "not_seen":
        comment = "whatoblock IP Intelligence"
        if answer.get("valid_until") and still_valid(answer["valid_until"]):
            comment += f", valid until {answer['valid_until']}"
        rows.append({"types": ["text"], "values": [summary(ip, answer)], "comment": comment})
        url = answer.get("evidence_url")
        if url and url.startswith("https://"):
            rows.append({"types": ["link"], "values": [url], "comment": f"whatoblock evidence for {ip}"})
    # remove_tags is never empty: that is what makes MISP change the tags of the attribute the event already
    # holds instead of trying to create it a second time.
    remove_tags = sorted(managed.difference(tags))
    rows.append({"types": [attribute_type], "values": [value], "tags": tags, "remove_tags": remove_tags})
    return {"results": rows}


def handler(q=False):
    if q is False:
        return False
    request = json.loads(q)
    config = request.get("config") or {}
    api_key = str(config.get("api_key") or "").strip()
    if not api_key:
        return {"error": "The whatoblock API key is missing (Plugin.Enrichment_whatoblock_api_key)."}
    if not (api_key.isascii() and api_key.isprintable()):
        return {"error": "The whatoblock API key holds characters no key has. Copy it again from your profile."}
    taxonomy_tags = str(config.get("taxonomy_tags") or "").strip().lower()
    if taxonomy_tags not in TRUE_VALUES + FALSE_VALUES:
        return {"error": "Plugin.Enrichment_whatoblock_taxonomy_tags must be true or false."}
    attribute_type = next((t for t in mispattributes["input"] if request.get(t)), None)
    if attribute_type is None:
        return {"error": "Send an ip-src, ip-dst, ip-src|port or ip-dst|port attribute."}
    value = request[attribute_type]
    ip = str(value).split("|", 1)[0].strip()
    if "/" in ip:
        return {"error": f"Ranges are not looked up: {ip[:64]}"}
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        address = None
    # Python accepts a zone id (fe80::1%eth0), the API does not.
    if address is None or "%" in ip:
        return {"error": f"Not an IP address: {ip[:64]}"}
    try:
        timeout = float(request.get("timeout") or DEFAULT_TIMEOUT)
    except (TypeError, ValueError):
        timeout = DEFAULT_TIMEOUT
    try:
        answer = lookup_in_time(str(address), api_key, max(timeout - TIMEOUT_MARGIN, MIN_TIMEOUT))
    except NotChecked as exc:
        # An error keeps the attribute as it was. An empty result would read as a clean address.
        return {"error": str(exc)}
    return build_results(attribute_type, value, str(address), answer, taxonomy_tags in TRUE_VALUES)


def introspection():
    return mispattributes


def version():
    return dict(moduleinfo, config=moduleconfig)
