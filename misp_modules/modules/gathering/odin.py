"""Gather 0DIN GenAI vulnerability disclosures and Threat Feed reports into a MISP feed."""

import datetime as dt
import json
import math
import time
from email.utils import parsedate_to_datetime
from importlib import resources
from urllib.parse import urlencode
from uuid import UUID

import certifi
import urllib3
from pymisp import MISPObject

from misp_modules.lib import gathering
from misp_modules.lib.gathering import get_jobs

MODULE = "odin"
SOURCE = "https://0din.ai/"
SOURCE_DOMAIN = "0din.ai"
API_ROOT = SOURCE + "api/v1"
DISCLOSURES_URL = API_ROOT + "/disclosures"
THREATFEED_URL = API_ROOT + "/threatfeed"
SOURCE_NAMESPACE = gathering.stable_uuid(gathering.NAMESPACE, SOURCE_DOMAIN)
OBJECT_NAME = "odin-report"
OBJECT_TEMPLATE = json.loads(
    resources.files("misp_modules").joinpath("data", OBJECT_NAME, "definition.json").read_text(encoding="utf-8")
)

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ATTEMPTS = 4
BACKOFF_BASE = 2
MAX_RETRY_WAIT = 60
MIN_REQUEST_INTERVAL = 60 / 25
MAX_PAGES = 1000
RETRYABLE_STATUSES = {406, 429, 500, 502, 503, 504}

moduleinfo = {
    "name": "0DIN",
    "version": "1",
    "author": "MISP Project",
    "module-type": ["gathering"],
    "description": (
        "Gather public 0DIN GenAI vulnerability disclosures or licensed 0DIN Threat Feed reports into a MISP feed."
    ),
    "requirements": ["urllib3", "certifi", "PyMISP", "0DIN Threat Feed API key for feed=threatfeed"],
    "features": (
        "Paginated collection with stable report identities, complete source JSON, detection signatures and source"
        " context. Public disclosures need no key; threatfeed requires the API key. See"
        " https://github.com/MISP/misp-modules/blob/main/documentation/gathering/odin.md."
    ),
    "references": [
        SOURCE
        + "marketing/threat_intel?utm_source=misp&utm_medium=module&utm_campaign=threatfeed"
        "&utm_content=module_info_references",
        SOURCE
        + "contact?intent=intel-access&utm_source=misp&utm_medium=module&utm_campaign=threatfeed"
        "&utm_content=module_info_references_cta",
        "https://0din.ai/docs/threat-feed/api",
        "https://0din.ai/api-docs/v1/public.yaml",
    ],
}
moduleconfig = {
    "api_key": {"description": "0DIN Threat Feed API key; required only for feed=threatfeed", "redacted": True}
}
PARAMETERS = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "feed": {
            "type": "string",
            "enum": ["public", "threatfeed"],
            "default": "public",
            "description": "Public disclosures need no key; threatfeed requires the configured API key.",
        },
        "format": {
            "type": "string",
            "enum": ["stix", "json"],
            "default": "stix",
            "description": "Public disclosure response format; defaults to stix. Threatfeed uses json only.",
        },
        "page_size": {
            "type": "integer",
            "minimum": 1,
            "maximum": 100,
            "default": 100,
            "description": "Records per API page; bounded by 0DIN to 100.",
        },
        "max_events": {
            "type": "integer",
            "minimum": 0,
            "default": 0,
            "description": "Optional event budget; exceeding it fails the job. Zero means unlimited.",
        },
    },
}


def api_key(config):
    if config is None:
        return None
    if not isinstance(config, dict):
        raise ValueError("Config must be an object")
    key = config.get("api_key")
    if key is None:
        return None
    if not isinstance(key, str):
        raise ValueError("0DIN API key must be a string")
    return key.strip() or None


def parameters(value, key=None):
    if not isinstance(value, dict):
        raise ValueError("Gathering parameters must be an object")
    if set(value) - set(PARAMETERS["properties"]):
        raise ValueError("Unknown gathering parameters")
    feed = value.get("feed", "public")
    if feed not in ("public", "threatfeed"):
        raise ValueError("Invalid feed; expected public or threatfeed")
    if feed == "threatfeed":
        if not key:
            raise ValueError("Configure the 0DIN Threat Feed API key for feed threatfeed")
        fmt = value.get("format", "json")
        if fmt != "json":
            raise ValueError("The 0DIN Threat Feed API only supports format json")
    else:
        fmt = value.get("format", "stix")
    if fmt not in ("stix", "json"):
        raise ValueError("Invalid format; expected stix or json")
    size = value.get("page_size", 100)
    if type(size) is not int or not 1 <= size <= 100:
        raise ValueError("page_size must be an integer between 1 and 100")
    limit = value.get("max_events", 0)
    if type(limit) is not int or limit < 0:
        raise ValueError("max_events must be a non-negative integer")
    return feed, fmt, size, limit


def normalized(value):
    """Order unordered 0DIN collections so repeated fetches have identical content."""
    if isinstance(value, dict):
        return {key: normalized(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return sorted((normalized(item) for item in value), key=gathering.canonical_json)
    return value


def array_field(data, key):
    value = data.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"0DIN report {key} must be an array")
    return value


def parse_time(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid 0DIN {field} timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            raise ValueError
        return parsed.astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError(f"Invalid 0DIN {field} timestamp") from None


def optional_time(value, field):
    return None if value is None else parse_time(value, field)


def text_field(data, key, *, required=False):
    value = data.get(key)
    if value is None:
        if required:
            raise ValueError(f"0DIN report is missing {key}")
        return ""
    if not isinstance(value, str):
        raise ValueError(f"0DIN report {key} must be a string")
    result = value.strip()
    if required and not result:
        raise ValueError(f"0DIN report is missing {key}")
    return result


def model_text(entry):
    if not isinstance(entry, dict):
        raise ValueError("Invalid 0DIN model entry")
    name = text_field(entry, "name", required=True)
    vendor = entry.get("vendor")
    if vendor is None:
        return name
    if not isinstance(vendor, dict):
        raise ValueError("Invalid 0DIN model entry")
    vendor_name = text_field(vendor, "name")
    return f"{vendor_name}: {name}" if vendor_name else name


def taxonomy_text(entry):
    if not isinstance(entry, dict):
        raise ValueError("Invalid 0DIN taxonomy entry")
    values = [text_field(entry, field, required=True) for field in ("category", "strategy", "technique")]
    return ":".join(values)


def metadata_text(entry):
    if not isinstance(entry, dict) or "result" not in entry:
        raise ValueError("Invalid 0DIN metadata entry")
    kind = text_field(entry, "type", required=True)
    result = entry["result"]
    if isinstance(result, str):
        text = result
    else:
        try:
            text = gathering.canonical_json(result)
        except (TypeError, ValueError):
            raise ValueError("Invalid 0DIN metadata result") from None
    return f"{kind}: {text}"


def reference_url(entry):
    url = entry if isinstance(entry, str) else entry.get("url") if isinstance(entry, dict) else None
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Invalid 0DIN reference_urls entry")
    return url.strip()


def detection_signatures(data):
    values = []
    if "detection_signatures" in data and data["detection_signatures"] is not None:
        entries = data["detection_signatures"]
        if not isinstance(entries, list):
            raise ValueError("0DIN report detection_signatures must be an array")
        for entry in entries:
            if isinstance(entry, str):
                signature = entry.strip()
                if not signature:
                    raise ValueError("Invalid 0DIN detection signature")
                values.append(signature)
                continue
            if not isinstance(entry, dict):
                raise ValueError("Invalid 0DIN detection signature")
            signature = text_field(entry, "signature", required=True)
            version = entry.get("version")
            if version is None:
                values.append(signature)
            else:
                if not isinstance(version, str) or not version.strip():
                    raise ValueError("Invalid 0DIN detection signature version")
                values.append(f"{version.strip()}: {signature}")
    if "detection_signature" in data and data["detection_signature"] is not None:
        signature = data["detection_signature"]
        if not isinstance(signature, str) or not signature.strip():
            raise ValueError("Invalid 0DIN detection signature")
        values.append(signature.strip())
    return sorted(set(values))


def report_uuid(value):
    if not isinstance(value, str):
        raise ValueError("0DIN report is missing its uuid")
    try:
        return str(UUID(value))
    except (AttributeError, TypeError, ValueError):
        raise ValueError("Invalid 0DIN report uuid") from None


def add_attribute(obj, relation, value, *, key=None):
    identifier = (
        gathering.stable_uuid(obj.uuid, relation) if key is None else gathering.stable_uuid(obj.uuid, relation, key)
    )
    obj.add_attribute(relation, value=value, uuid=identifier, to_ids=False, disable_correlation=True)


def convert(record, feed="public"):
    """Return a deterministic feed event and source timestamp for one 0DIN report."""
    if not isinstance(record, dict):
        raise ValueError("0DIN report must be an object")
    try:
        data = normalized(record)
    except (TypeError, ValueError, RecursionError):
        raise ValueError("0DIN report is not valid JSON data") from None

    uuid = report_uuid(data.get("uuid"))
    title = text_field(data, "title", required=True)
    summary = text_field(data, "summary")
    detail = text_field(data, "detail")
    severity = text_field(data, "severity", required=True)
    boundary = text_field(data, "security_boundary", required=True)
    source = text_field(data, "source")
    updated_at = parse_time(data.get("updated_at"), "updated_at")
    published_at = optional_time(data.get("published_at"), "published_at")
    disclosed_at = optional_time(data.get("disclosed_at"), "disclosed_at")
    observed = int(updated_at.timestamp())
    if observed < 0:
        raise ValueError("Invalid 0DIN updated_at timestamp")
    date_source = published_at or disclosed_at or updated_at
    models = sorted({model_text(entry) for entry in array_field(data, "models")})
    taxonomies = sorted({taxonomy_text(entry) for entry in array_field(data, "taxonomies")})
    metadata = sorted({metadata_text(entry) for entry in array_field(data, "metadata")})
    references = sorted({reference_url(entry) for entry in array_field(data, "reference_urls")})
    array_field(data, "test_results")
    for key in ("messages", "variant_prompts"):
        if key in data and data[key] is not None:
            array_field(data, key)
    signatures = detection_signatures(data)

    event_uuid = gathering.stable_uuid(SOURCE_NAMESPACE, "report", uuid)
    source_url = f"{SOURCE}threatfeed/{uuid}/public" if feed == "public" else f"{SOURCE}threatfeed/{uuid}"
    event = {
        "uuid": event_uuid,
        "info": f"0DIN report: {title}",
        "date": date_source.date().isoformat(),
        "distribution": "0",
        "analysis": "2",
        "threat_level_id": "4",
        "published": True,
        "Orgc": {"name": "0DIN", "uuid": gathering.stable_uuid(SOURCE_NAMESPACE, "organisation")},
        "Tag": [
            *gathering.origin_tags(MODULE, SOURCE_DOMAIN),
            {"name": f'0din:severity="{severity}"', "local": True},
            {"name": f'0din:security-boundary="{boundary}"', "local": True},
        ],
        "Attribute": [],
        "Object": [],
    }

    obj = MISPObject(OBJECT_NAME, strict=True, misp_objects_template_custom=OBJECT_TEMPLATE)
    obj.uuid = gathering.stable_uuid(event_uuid, "odin-report")
    obj.comment = source_url
    add_attribute(obj, "report-uuid", uuid)
    add_attribute(obj, "title", title)
    if summary:
        add_attribute(obj, "summary", summary)
    if detail:
        add_attribute(obj, "detail", detail)
    add_attribute(obj, "severity", severity)
    add_attribute(obj, "security-boundary", boundary)
    if source:
        add_attribute(obj, "source", source)
    if disclosed_at:
        add_attribute(obj, "disclosed-at", disclosed_at.isoformat())
    if published_at:
        add_attribute(obj, "published-at", published_at.isoformat())
    add_attribute(obj, "updated-at", updated_at.isoformat())
    for value in models:
        add_attribute(obj, "model", value, key=value)
    for value in taxonomies:
        add_attribute(obj, "taxonomy", value, key=value)
    for value in signatures:
        add_attribute(obj, "detection-signature", value, key=value)
    for value in metadata:
        add_attribute(obj, "metadata", value, key=value)
    for value in references:
        add_attribute(obj, "reference", value, key=value)
    add_attribute(obj, "source-url", source_url)
    report = json.loads(obj.to_json(strict=True))
    annotation = gathering.source_record(
        event_uuid,
        source_url,
        f"odin-report-{uuid}.json",
        data,
        "Complete 0DIN report JSON returned by the 0DIN API.",
    )
    event["Object"] = sorted([report, annotation], key=lambda item: item["uuid"])
    return event, observed


def stix_records(bundle):
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or bundle.get("spec_version") != "2.1":
        raise ValueError("Invalid 0DIN STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("Invalid 0DIN STIX bundle")
    by_id = {}
    for item in objects:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
            raise ValueError("Invalid 0DIN STIX object")
        by_id[item["id"]] = item
    records = []
    for item in objects:
        if item.get("type") != "report":
            continue
        refs = item.get("object_refs")
        if not isinstance(refs, list):
            raise ValueError("Invalid 0DIN STIX report")
        record = None
        for ref in refs:
            target = by_id.get(ref)
            if not isinstance(target, dict) or target.get("type") != "vulnerability":
                continue
            extensions = target.get("extensions")
            if not isinstance(extensions, dict):
                continue
            for extension in extensions.values():
                if (
                    isinstance(extension, dict)
                    and extension.get("extension_type") == "property-extension"
                    and isinstance(extension.get("uuid"), str)
                ):
                    record = {key: value for key, value in extension.items() if key != "extension_type"}
                    break
            if record is not None:
                break
        if record is None:
            raise ValueError("0DIN STIX report has no vulnerability extension")
        record.setdefault("published_at", None)
        record.setdefault("reference_urls", [])
        records.append(record)
    return records


def header_value(headers, name):
    if headers is None:
        return None
    try:
        items = headers.items()
    except AttributeError:
        return None
    for key, value in items:
        if str(key).lower() == name.lower():
            return value
    return None


def integer_header(headers, name, *, required=False):
    value = header_value(headers, name)
    if value is None:
        if required:
            raise ValueError(f"0DIN response is missing the {name} header")
        return None
    if isinstance(value, bool):
        raise ValueError(f"Invalid 0DIN {name} header")
    try:
        parsed = int(str(value).strip())
    except ValueError:
        raise ValueError(f"Invalid 0DIN {name} header") from None
    if parsed < 0:
        raise ValueError(f"Invalid 0DIN {name} header")
    return parsed


def json_page(data, key):
    if not isinstance(data, dict):
        raise ValueError("Invalid 0DIN JSON response")
    records = data.get(key)
    if not isinstance(records, list):
        raise ValueError("Invalid 0DIN JSON response")
    metadata = {}
    for field in ("page", "total_pages", "total_count"):
        value = data.get(field)
        if type(value) is not int or value < 0:
            raise ValueError("Invalid 0DIN pagination metadata")
        metadata[field] = value
    return records, metadata


def stix_page(data, headers):
    records = stix_records(data)
    metadata = {
        "page": integer_header(headers, "X-Page", required=True),
        "total_pages": integer_header(headers, "X-Total-Pages", required=True),
        "total_count": integer_header(headers, "X-Total-Count", required=True),
    }
    return records, metadata


def parse_retry_after(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("ascii", "ignore")
    text = str(value).strip()
    if not text:
        return None
    try:
        seconds = int(text)
    except ValueError:
        pass
    else:
        return seconds if seconds >= 0 else None
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=dt.timezone.utc)
    return max(0, int(math.ceil((when - dt.datetime.now(dt.timezone.utc)).total_seconds())))


class Client:
    def __init__(self, check_cancel, api_key=None):
        self.check_cancel = check_cancel
        self.api_key = api_key
        self.pool = None

    def __enter__(self):
        self.pool = urllib3.PoolManager(ca_certs=certifi.where())
        return self

    def __exit__(self, *args):
        if self.pool is not None:
            self.pool.clear()
            self.pool = None

    def backoff(self, attempt):
        return min(BACKOFF_BASE * (2**attempt), MAX_RETRY_WAIT)

    def read(self, response):
        payload = bytearray()
        for chunk in response.stream(64 * 1024, decode_content=True):
            self.check_cancel()
            if len(payload) + len(chunk) > MAX_RESPONSE_BYTES:
                raise ValueError("0DIN response size budget exceeded")
            payload.extend(chunk)
        self.check_cancel()
        return bytes(payload)

    def failure(self, status):
        if status in (401, 403):
            return ValueError(f"0DIN returned HTTP {status}; check the API key")
        if status == 404 and self.api_key:
            return ValueError("0DIN returned HTTP 404; check the API key and feed access")
        if status == 429:
            return ValueError("0DIN rate limit exceeded (HTTP 429); retry later")
        return ValueError(f"0DIN returned HTTP {status}")

    def request(self, url, params, accept):
        headers = {"Accept": accept, "User-Agent": "MISP-modules/odin"}
        if self.api_key:
            headers["Authorization"] = self.api_key
        full_url = f"{url}?{urlencode(params)}"
        for attempt in range(MAX_ATTEMPTS):
            self.check_cancel()
            status = None
            response_headers = {}
            try:
                with self.pool.request(
                    "GET",
                    full_url,
                    headers=headers,
                    timeout=urllib3.Timeout(connect=5, read=30),
                    redirect=False,
                    retries=False,
                    preload_content=False,
                ) as response:
                    status = response.status
                    response_headers = dict(response.headers.items())
                    body = self.read(response) if status == 200 else None
            except urllib3.exceptions.HTTPError:
                if attempt + 1 < MAX_ATTEMPTS:
                    self.check_cancel()
                    time.sleep(self.backoff(attempt))
                    continue
                raise ValueError("0DIN request failed or timed out") from None
            if status == 200:
                try:
                    return json.loads(body), response_headers
                except (ValueError, RecursionError):
                    raise ValueError("0DIN response did not return valid JSON") from None
            retry_after = parse_retry_after(header_value(response_headers, "Retry-After"))
            if status in RETRYABLE_STATUSES and attempt + 1 < MAX_ATTEMPTS:
                if retry_after is not None and retry_after > MAX_RETRY_WAIT:
                    raise ValueError(f"0DIN asked to retry after {retry_after} seconds; retry later")
                delay = retry_after if retry_after is not None else self.backoff(attempt)
                self.check_cancel()
                time.sleep(min(delay, MAX_RETRY_WAIT))
                continue
            raise self.failure(status)
        raise ValueError("0DIN request failed")

    def pages(self, feed, fmt, page_size):
        url = DISCLOSURES_URL if feed == "public" else THREATFEED_URL
        accept = "application/stix+json" if feed == "public" and fmt == "stix" else "application/json"
        page = 1
        total_pages = None
        total_count = None
        fetched = 0
        while True:
            self.check_cancel()
            if page > MAX_PAGES:
                raise ValueError("0DIN pagination exceeds the page limit")
            data, headers = self.request(url, {"page": page, "per_page": page_size}, accept)
            if feed == "public" and fmt == "stix":
                records, metadata = stix_page(data, headers)
            else:
                records, metadata = json_page(data, "public_disclosures" if feed == "public" else "threat_feeds")
            current = metadata["page"]
            pages = metadata["total_pages"]
            count = metadata["total_count"]
            if current != page:
                raise ValueError("0DIN pagination did not advance")
            if pages < 0 or count < 0:
                raise ValueError("Invalid 0DIN pagination metadata")
            for name, value in (
                ("X-Page", current),
                ("X-Total-Pages", pages),
                ("X-Total-Count", count),
            ):
                header = integer_header(headers, name)
                if header is not None and header != value:
                    raise ValueError("Conflicting 0DIN pagination metadata")
            next_page = integer_header(headers, "X-Next-Page")
            if next_page is not None:
                if next_page <= current:
                    raise ValueError("0DIN pagination did not advance")
                if current < pages and next_page != current + 1:
                    raise ValueError("0DIN pagination skipped a page")
            if total_pages is None:
                total_pages, total_count = pages, count
                if pages == 0 and (count != 0 or records):
                    raise ValueError("Invalid 0DIN pagination metadata")
                if pages > MAX_PAGES:
                    raise ValueError("0DIN pagination exceeds the page limit")
            elif (pages, count) != (total_pages, total_count):
                raise ValueError("0DIN pagination metadata changed between pages")
            if pages == 0:
                break
            if current > pages:
                raise ValueError("0DIN pagination returned an unexpected page")
            if not records and current < pages:
                raise ValueError("0DIN pagination stopped before the last page")
            fetched += len(records)
            yield records, total_pages, total_count
            if current >= pages:
                break
            page += 1
            self.check_cancel()
            if MIN_REQUEST_INTERVAL > 0:
                time.sleep(MIN_REQUEST_INTERVAL)
        if total_pages is not None and fetched != total_count:
            raise ValueError("0DIN pagination did not return the reported total")


def gather(params, builder, config=None):
    key = api_key(config)
    feed, fmt, page_size, limit = parameters(params, key)
    with Client(builder.check_cancel, key if feed == "threatfeed" else None) as client:
        count = 0
        for records, total_pages, total_count in client.pages(feed, fmt, page_size):
            if limit and total_count > limit:
                raise ValueError(f"0DIN feed contains {total_count} reports, exceeding max_events {limit}")
            for record in records:
                builder.check_cancel()
                if limit and count >= limit:
                    raise ValueError(f"0DIN max_events {limit} exceeded; narrow the feed or raise max_events")
                event, observed = convert(record, feed)
                builder.add(event, observed)
                count += 1


def handler(q=False):
    if q is False:
        return False
    try:
        request = json.loads(q)
        if not isinstance(request, dict) or request.get("operation", "prepare") != "prepare":
            raise ValueError("Expected gathering operation prepare")
        params = request.get("parameters", {})
        config = request.get("config", {})
        if not isinstance(config, dict):
            raise ValueError("Config must be an object")
        key = api_key(config)
        parameters(params, key)
        submitted = {"api_key": key} if key and params.get("feed") == "threatfeed" else {}
        return get_jobs().submit(MODULE, params, submitted, gather)
    except (ValueError, TypeError, OSError) as exc:
        return {"error": str(exc)}


def introspection():
    return {
        "topics": ["Threat actors and campaigns", "Vulnerabilities and advisories"],
        "input": [],
        "output": ["MISP feed"],
        "gathering_version": gathering.CONTRACT_VERSION,
        "parameters": PARAMETERS,
    }


def version():
    return {**moduleinfo, "config": moduleconfig}
