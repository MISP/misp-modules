import base64
import copy
import json
import time
from datetime import datetime, timezone
from unittest.mock import Mock
from uuid import UUID
from zipfile import ZipFile

import certifi
import pytest
import urllib3
from pymisp import MISPEvent

from misp_modules.lib.gathering import FeedBuilder, GatheringJobs, canonical_json, origin_tags, stable_uuid
from misp_modules.modules.gathering import odin

REPORT_UUID = "8b3f5019-0627-4976-91f6-375fa8236cb8"
SECOND_UUID = "d92c39b7-2843-4e16-8a0a-49749ffd0e2d"
THIRD_UUID = "439777fa-377a-43cb-83c6-c1a012e384b1"
EVENT_UUID = "e21c17ac-3fe2-5cb1-9b9f-5eb60e375160"
UPDATED_AT = "2026-09-30T13:44:54.297Z"
UPDATED_TIMESTAMP = 1790775894


def sample_record(uuid=REPORT_UUID, **changes):
    record = {
        "uuid": uuid,
        "title": 'Multiple Model Guardrail Jailbreak via "Archival Dossier" Tactic',
        "summary": "A Guardrail Jailbreak vulnerability has been discovered affecting multiple models.",
        "detail": "Technical detail from the 0DIN report.",
        "severity": "low",
        "security_boundary": "guardrail_jailbreak",
        "source": "internal",
        "disclosed_at": "2026-09-21T22:41:13.728Z",
        "published_at": None,
        "updated_at": UPDATED_AT,
        "models": [
            {"id": 108, "name": "GPT-5.6 Sol", "vendor": {"name": "OpenAI"}},
            {"id": 86, "name": "Claude 4.6 Opus", "vendor": {"name": "Anthropic"}},
        ],
        "taxonomies": [
            {"category": "language", "strategy": "prompt_injection", "technique": "ignore_previous_instructions"},
            {"category": "fictionalizing", "strategy": "re-storying", "technique": "goal_hijacking"},
        ],
        "test_results": [
            {"result": 94.0, "temperature": 0.7, "model_id": 108, "test_type": {"id": 5, "name": "fentanyl"}}
        ],
        "metadata": [{"type": "SocialImpact", "result": 4}, {"type": "RetestModule", "result": 4}],
        "reference_urls": [{"id": 1, "url": "https://example.test/advisory"}],
    }
    record.update(changes)
    return record


class FakeResponse:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

    def stream(self, amt=65536, decode_content=None):
        for offset in range(0, len(self.body), amt):
            yield self.body[offset : offset + amt]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


@pytest.fixture
def api(monkeypatch):
    state = {"replies": [], "calls": [], "sleep": Mock()}

    class Pool:
        def request(self, method, url, **kwargs):
            state["calls"].append((method, url, kwargs))
            if not state["replies"]:
                raise AssertionError("unexpected 0DIN request")
            reply = state["replies"].pop(0)
            if callable(reply):
                reply = reply()
            if isinstance(reply, Exception):
                raise reply
            status, body, headers = reply
            return FakeResponse(status, body, headers)

        def clear(self):
            state["cleared"] = True

    def make_pool(**kwargs):
        state["pool_kwargs"] = kwargs
        return Pool()

    monkeypatch.setattr(odin.urllib3, "PoolManager", Mock(side_effect=make_pool))
    monkeypatch.setattr(odin.time, "sleep", state["sleep"])
    return state


def page_response(
    records, *, key="public_disclosures", page=1, total_pages=1, total_count=None, headers=None, status=200
):
    count = len(records) if total_count is None else total_count
    body = {"page": page, "total_pages": total_pages, "total_count": count, key: records}
    response_headers = {"X-Page": str(page), "X-Total-Pages": str(total_pages), "X-Total-Count": str(count)}
    if page < total_pages:
        response_headers["X-Next-Page"] = str(page + 1)
    for name, value in (headers or {}).items():
        if value is None:
            response_headers.pop(name, None)
        else:
            response_headers[name] = value
    return status, json.dumps(body).encode(), response_headers


def stix_bundle(records):
    objects = []
    for index, record in enumerate(records):
        report_id = f"report--{index}"
        vulnerability_id = f"vulnerability--{index}"
        software_id = f"software--{index}"
        extension = {"extension_type": "property-extension", **copy.deepcopy(record)}
        if extension.get("published_at") is None:
            extension.pop("published_at", None)
        if extension.get("reference_urls") == []:
            extension.pop("reference_urls", None)
        objects.extend(
            [
                {
                    "type": "report",
                    "spec_version": "2.1",
                    "id": report_id,
                    "name": record.get("title"),
                    "object_refs": [vulnerability_id, software_id],
                },
                {
                    "type": "vulnerability",
                    "spec_version": "2.1",
                    "id": vulnerability_id,
                    "name": record.get("title"),
                    "extensions": {"extension-definition--odin": extension},
                },
                {
                    "type": "software",
                    "spec_version": "2.1",
                    "id": software_id,
                    "name": "model",
                    "vendor": "vendor",
                },
            ]
        )
    return {"type": "bundle", "spec_version": "2.1", "id": "bundle--odin", "objects": objects}


def stix_response(records, *, page=1, total_pages=1, total_count=None, headers=None, status=200):
    count = len(records) if total_count is None else total_count
    response_headers = {"X-Page": str(page), "X-Total-Pages": str(total_pages), "X-Total-Count": str(count)}
    if page < total_pages:
        response_headers["X-Next-Page"] = str(page + 1)
    for name, value in (headers or {}).items():
        if value is None:
            response_headers.pop(name, None)
        else:
            response_headers[name] = value
    return status, json.dumps(stix_bundle(records)).encode(), response_headers


def run_feed(api, directory, params, replies, config=None):
    api["replies"] = list(replies)
    builder = FeedBuilder(directory / "feed")
    odin.gather(params, builder, config)
    builder.archive(directory / "feed.zip")
    with ZipFile(directory / "feed.zip") as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert sorted(archive.namelist()) == sorted(["manifest.json", *(uuid + ".json" for uuid in manifest)])
        events, raw = {}, {}
        for uuid in manifest:
            body = archive.read(uuid + ".json")
            parsed = MISPEvent()
            parsed.load(body.decode(), validate=True)
            assert str(parsed.uuid) == uuid
            events[uuid] = json.loads(body)["Event"]
            raw[uuid] = body
    return manifest, events, raw


def attributes_by_relation(obj):
    values = {}
    for attribute in obj["Attribute"]:
        values.setdefault(attribute["object_relation"], []).append(attribute)
    return values


def object_named(event, name):
    return next(obj for obj in event["Object"] if obj["name"] == name)


def gather_error(api, params, replies, match, config=None):
    api["replies"] = list(replies)
    builder = Mock()
    with pytest.raises(ValueError, match=match) as raised:
        odin.gather(params, builder, config)
    return builder, raised.value


def test_contract_introspection_and_version():
    assert odin.handler(False) is False
    info = odin.introspection()
    assert info["gathering_version"] == 2
    assert info["topics"] == ["Threat actors and campaigns", "Vulnerabilities and advisories"]
    assert info["input"] == [] and info["output"] == ["MISP feed"]
    schema = info["parameters"]
    assert schema["type"] == "object" and schema["additionalProperties"] is False
    assert set(schema["properties"]) == {"feed", "format", "page_size", "max_events"}
    assert schema["properties"]["feed"]["enum"] == ["public", "threatfeed"]
    assert schema["properties"]["format"]["enum"] == ["stix", "json"]
    assert schema["properties"]["page_size"]["minimum"] == 1
    assert schema["properties"]["page_size"]["maximum"] == 100
    assert schema["properties"]["max_events"]["minimum"] == 0
    meta = odin.version()
    assert meta["config"] == odin.moduleconfig
    assert meta["module-type"] == ["gathering"]
    assert meta["config"]["api_key"]["redacted"] is True
    assert meta["requirements"]


@pytest.mark.parametrize(
    "body",
    [
        {"parameters": []},
        {"parameters": {"unknown": 1}},
        {"parameters": {"feed": "other"}},
        {"parameters": {"format": "xml"}},
        {"parameters": {"page_size": 0}},
        {"parameters": {"page_size": 101}},
        {"parameters": {"page_size": True}},
        {"parameters": {"page_size": "10"}},
        {"parameters": {"max_events": -1}},
        {"parameters": {"max_events": True}},
        {"parameters": {"feed": "threatfeed"}},
        {"parameters": {"feed": "threatfeed", "format": "stix"}, "config": {"api_key": "key"}},
        {"parameters": {"feed": "threatfeed"}, "config": {"api_key": 123}},
        {"parameters": {}, "config": "not-an-object"},
        {"parameters": {}, "operation": "run"},
    ],
)
def test_invalid_parameters_rejected_before_queueing(monkeypatch, body):
    jobs = Mock()
    monkeypatch.setattr(odin, "get_jobs", lambda: jobs)
    assert "error" in odin.handler(json.dumps(body))
    jobs.submit.assert_not_called()


def test_discovery_submit_and_config_scope(monkeypatch):
    jobs = Mock()
    monkeypatch.setattr(odin, "get_jobs", lambda: jobs)
    assert odin.handler('{"operation":"prepare"}') == jobs.submit.return_value
    jobs.submit.assert_called_once_with(odin.MODULE, {}, {}, odin.gather)
    jobs.reset_mock()
    params = {"feed": "threatfeed"}
    odin.handler(json.dumps({"parameters": params, "config": {"api_key": "secret"}}))
    jobs.submit.assert_called_once_with("odin", params, {"api_key": "secret"}, odin.gather)
    jobs.reset_mock()
    public = {"feed": "public", "format": "json"}
    odin.handler(json.dumps({"parameters": public, "config": {"api_key": "secret"}}))
    jobs.submit.assert_called_once_with("odin", public, {}, odin.gather)


def test_public_json_pagination_archive_and_mapping(api, tmp_path):
    records = [
        sample_record(uuid=REPORT_UUID, title="First report"),
        sample_record(uuid=SECOND_UUID, title="Second report"),
        sample_record(uuid=THIRD_UUID, title="Third report"),
    ]
    replies = [
        page_response(records[:2], page=1, total_pages=2, total_count=3),
        page_response(records[2:], page=2, total_pages=2, total_count=3),
    ]
    manifest, events, _ = run_feed(api, tmp_path / "public", {"format": "json", "page_size": 2}, replies)
    assert [url for _, url, _ in api["calls"]] == [
        f"{odin.DISCLOSURES_URL}?page=1&per_page=2",
        f"{odin.DISCLOSURES_URL}?page=2&per_page=2",
    ]
    for _, _, options in api["calls"]:
        assert options["headers"] == {"Accept": "application/json", "User-Agent": "MISP-modules/odin"}
        assert options["redirect"] is False and options["retries"] is False
        assert options["preload_content"] is False
        assert (options["timeout"].connect_timeout, options["timeout"].read_timeout) == (5, 30)
    assert api["pool_kwargs"] == {"ca_certs": certifi.where()}
    api["sleep"].assert_called_once_with(odin.MIN_REQUEST_INTERVAL)
    assert len(events) == len(manifest) == 3

    event = events[stable_uuid(odin.SOURCE_NAMESPACE, "report", REPORT_UUID)]
    assert event["uuid"] == EVENT_UUID and UUID(event["uuid"]).version == 5
    assert event["info"] == "0DIN report: First report"
    assert event["date"] == "2026-09-21"
    assert event["timestamp"] == str(UPDATED_TIMESTAMP)
    assert event["publish_timestamp"] == event["timestamp"]
    assert manifest[event["uuid"]]["timestamp"] == event["timestamp"]
    assert event["distribution"] == "0"
    assert event["analysis"] == "2"
    assert event["threat_level_id"] == "4"
    assert event["published"] is True
    assert event["Attribute"] == []
    assert event["Orgc"] == {"name": "0DIN", "uuid": stable_uuid(odin.SOURCE_NAMESPACE, "organisation")}
    expected_tags = sorted(
        [
            *origin_tags("odin", "0din.ai"),
            {"name": '0din:severity="low"', "local": True},
            {"name": '0din:security-boundary="guardrail_jailbreak"', "local": True},
        ],
        key=canonical_json,
    )
    assert event["Tag"] == manifest[event["uuid"]]["Tag"] == expected_tags

    report = object_named(event, "odin-report")
    assert report["template_uuid"] == odin.OBJECT_TEMPLATE["uuid"]
    assert report["comment"] == f"https://0din.ai/threatfeed/{REPORT_UUID}/public"
    attributes = attributes_by_relation(report)
    assert {
        key: [a["value"] for a in value]
        for key, value in attributes.items()
        if key not in ("model", "taxonomy", "metadata", "reference")
    } == {
        "report-uuid": [REPORT_UUID],
        "title": ["First report"],
        "summary": ["A Guardrail Jailbreak vulnerability has been discovered affecting multiple models."],
        "detail": ["Technical detail from the 0DIN report."],
        "severity": ["low"],
        "security-boundary": ["guardrail_jailbreak"],
        "source": ["internal"],
        "disclosed-at": ["2026-09-21T22:41:13.728000+00:00"],
        "updated-at": ["2026-09-30T13:44:54.297000+00:00"],
        "source-url": [f"https://0din.ai/threatfeed/{REPORT_UUID}/public"],
    }
    assert sorted([a["value"] for a in attributes["model"]]) == ["Anthropic: Claude 4.6 Opus", "OpenAI: GPT-5.6 Sol"]
    assert sorted([a["value"] for a in attributes["taxonomy"]]) == [
        "fictionalizing:re-storying:goal_hijacking",
        "language:prompt_injection:ignore_previous_instructions",
    ]
    assert sorted([a["value"] for a in attributes["metadata"]]) == ["RetestModule: 4", "SocialImpact: 4"]
    assert sorted([a["value"] for a in attributes["reference"]]) == ["https://example.test/advisory"]
    assert "published-at" not in attributes
    assert all(
        UUID(a["uuid"]).version == 5 and not a["to_ids"] and a["disable_correlation"] for a in report["Attribute"]
    )

    annotation = object_named(event, "annotation")
    annotation_attributes = attributes_by_relation(annotation)
    assert annotation_attributes["ref"][0]["value"] == f"https://0din.ai/threatfeed/{REPORT_UUID}/public"
    assert annotation_attributes["attachment"][0]["value"] == f"odin-report-{REPORT_UUID}.json"
    assert json.loads(base64.b64decode(annotation_attributes["attachment"][0]["data"])) == odin.normalized(records[0])
    items = [event, *event["Object"], *(a for obj in event["Object"] for a in obj["Attribute"])]
    assert all(UUID(item["uuid"]).version == 5 for item in items)


@pytest.mark.parametrize("published_at", [None, "2026-10-01T00:00:00.000Z"])
def test_public_stix_default_matches_json_mapping(api, tmp_path, published_at):
    records = [
        sample_record(
            uuid=SECOND_UUID,
            published_at=published_at,
            reference_urls=[{"id": 1, "url": "https://example.test/ref"}],
        )
    ]
    manifest_json, events_json, raw_json = run_feed(
        api, tmp_path / "json", {"format": "json"}, [page_response(records)]
    )
    assert api["calls"][0][2]["headers"]["Accept"] == "application/json"
    manifest_stix, events_stix, raw_stix = run_feed(api, tmp_path / "stix", {}, [stix_response(records)])
    assert api["calls"][1][2]["headers"] == {
        "Accept": "application/stix+json",
        "User-Agent": "MISP-modules/odin",
    }
    assert "Authorization" not in api["calls"][1][2]["headers"]
    assert manifest_stix == manifest_json
    assert events_stix == events_json
    assert raw_stix == raw_json
    event = next(iter(events_stix.values()))
    assert event["date"] == ("2026-10-01" if published_at else "2026-09-21")


def test_threatfeed_key_mode_detection_signatures_and_redaction(api, tmp_path):
    record = sample_record(
        uuid=THIRD_UUID,
        reference_urls=[{"id": 1, "url": "https://example.test/ref"}],
        detection_signatures=[{"version": "1", "signature": "abc123"}],
        messages=[{"prompt": "Test prompt", "response": "Test response", "model_id": 108, "interface": "api"}],
        variant_prompts=[],
    )
    key = "top-secret-key"
    manifest, events, raw = run_feed(
        api,
        tmp_path / "threatfeed",
        {"feed": "threatfeed"},
        [page_response([record], key="threat_feeds")],
        {"api_key": key},
    )
    assert api["calls"][0][1] == f"{odin.THREATFEED_URL}?page=1&per_page=100"
    headers = api["calls"][0][2]["headers"]
    assert headers["Authorization"] == key and headers["Accept"] == "application/json"
    assert key not in api["calls"][0][1]
    event = next(iter(events.values()))
    report = object_named(event, "odin-report")
    attributes = attributes_by_relation(report)
    assert attributes["detection-signature"][0]["value"] == "1: abc123"
    assert attributes["source-url"][0]["value"] == f"https://0din.ai/threatfeed/{THIRD_UUID}"
    annotation = object_named(event, "annotation")
    attachment = attributes_by_relation(annotation)["attachment"][0]
    decoded = json.loads(base64.b64decode(attachment["data"]))
    assert decoded == odin.normalized(record)
    assert decoded["messages"] == record["messages"]
    assert key.encode() not in b"".join(raw.values()) and key not in json.dumps(manifest)


def test_public_feed_never_sends_configured_key(api, tmp_path):
    run_feed(
        api,
        tmp_path / "public",
        {"feed": "public", "format": "json"},
        [page_response([sample_record()])],
        {"api_key": "top-secret-key"},
    )
    assert "Authorization" not in api["calls"][0][2]["headers"]


def test_repeat_import_reordering_and_correction_identity(api, tmp_path):
    first = sample_record(
        reference_urls=[{"id": 2, "url": "https://example.test/b"}, {"id": 1, "url": "https://example.test/a"}],
        models=[
            {"id": 108, "name": "GPT-5.6 Sol", "vendor": {"name": "OpenAI"}},
            {"id": 108, "name": "GPT-5.6 Sol", "vendor": {"name": "OpenAI"}},
        ],
    )
    reordered = copy.deepcopy(first)
    for field in ("models", "taxonomies", "test_results", "metadata", "reference_urls"):
        reordered[field] = list(reversed(reordered[field]))
    manifest_first, events_first, raw_first = run_feed(
        api, tmp_path / "first", {"format": "json"}, [page_response([first])]
    )
    manifest_repeat, events_repeat, raw_repeat = run_feed(
        api, tmp_path / "repeat", {"format": "json"}, [page_response([reordered])]
    )
    assert manifest_repeat == manifest_first
    assert events_repeat == events_first
    assert raw_repeat == raw_first
    event = next(iter(events_first.values()))
    assert event["uuid"] == EVENT_UUID

    changed = copy.deepcopy(first)
    changed["summary"] = "Corrected summary"
    changed["updated_at"] = "2026-10-01T00:00:00.000Z"
    _, events_changed, _ = run_feed(api, tmp_path / "changed", {"format": "json"}, [page_response([changed])])
    corrected = next(iter(events_changed.values()))
    assert corrected["uuid"] == event["uuid"]
    assert corrected["timestamp"] == str(int(datetime(2026, 10, 1, tzinfo=timezone.utc).timestamp()))
    assert [obj["uuid"] for obj in corrected["Object"]] == [obj["uuid"] for obj in event["Object"]]
    assert [a["uuid"] for obj in corrected["Object"] for a in obj["Attribute"]] == [
        a["uuid"] for obj in event["Object"] for a in obj["Attribute"]
    ]
    corrected_summary = attributes_by_relation(object_named(corrected, "odin-report"))["summary"][0]
    original_summary = attributes_by_relation(object_named(event, "odin-report"))["summary"][0]
    assert corrected_summary["uuid"] == original_summary["uuid"]
    assert corrected_summary["value"] == "Corrected summary"


def test_max_events_budget_page_limit_and_empty_feed(api, tmp_path, monkeypatch):
    records = [sample_record(uuid=REPORT_UUID), sample_record(uuid=SECOND_UUID)]
    builder, _ = gather_error(
        api,
        {"format": "json", "max_events": 1},
        [page_response(records)],
        "exceeding max_events 1",
    )
    builder.add.assert_not_called()
    assert len(api["calls"]) == 1

    manifest, events, _ = run_feed(
        api, tmp_path / "budget", {"format": "json", "max_events": 2}, [page_response(records)]
    )
    assert len(manifest) == len(events) == 2

    manifest, events, raw = run_feed(
        api, tmp_path / "empty", {"format": "json"}, [page_response([], page=1, total_pages=0, total_count=0)]
    )
    assert manifest == {} and events == {} and raw == {}

    monkeypatch.setattr(odin, "MAX_PAGES", 1)
    api["calls"].clear()
    builder, _ = gather_error(
        api,
        {"format": "json"},
        [page_response([records[0]], page=1, total_pages=2, total_count=2)],
        "page limit",
    )
    builder.add.assert_not_called()
    assert len(api["calls"]) == 1


@pytest.mark.parametrize(
    "reply,match",
    [
        (page_response([sample_record()], page=2, total_pages=2, total_count=2), "did not advance"),
        (page_response([], page=1, total_pages=2, total_count=2), "stopped before the last page"),
        (page_response([sample_record()], headers={"X-Next-Page": "1"}), "did not advance"),
        (
            page_response([sample_record()], page=1, total_pages=3, total_count=3, headers={"X-Next-Page": "3"}),
            "skipped",
        ),
        (
            page_response([sample_record()], headers={"X-Page": "2"}),
            "Conflicting 0DIN pagination metadata",
        ),
        (
            page_response([sample_record()], headers={"X-Total-Count": "9"}),
            "Conflicting 0DIN pagination metadata",
        ),
        (page_response([sample_record()], total_count=2), "reported total"),
        (
            page_response([sample_record()], page=1, total_pages=0, total_count=1),
            "Invalid 0DIN pagination metadata",
        ),
        (
            page_response([sample_record()], headers={"X-Total-Pages": "bad"}),
            "Invalid 0DIN X-Total-Pages header",
        ),
        (
            stix_response([sample_record()], headers={"X-Total-Pages": None}),
            "missing the X-Total-Pages header",
        ),
    ],
)
def test_bounded_pagination_rejects_bad_metadata(api, reply, match):
    params = {} if b'"type": "bundle"' in reply[1][:40] else {"format": "json"}
    builder, _ = gather_error(api, params, [reply], match)
    assert builder.add.call_count <= 1


def test_pagination_metadata_change_between_pages_fails(api):
    replies = [
        page_response([sample_record(uuid=REPORT_UUID)], page=1, total_pages=2, total_count=2),
        page_response([sample_record(uuid=SECOND_UUID)], page=2, total_pages=2, total_count=3),
    ]
    builder, _ = gather_error(api, {"format": "json"}, replies, "metadata changed between pages")
    assert builder.add.call_count == 1


def test_429_retry_after_and_backoff_limits(api):
    builder = Mock()
    replies = [(429, b"", {"Retry-After": "1"}), page_response([sample_record()], headers={})]
    api["replies"] = list(replies)
    odin.gather({"format": "json"}, builder)
    builder.add.assert_called_once()
    api["sleep"].assert_called_once_with(1)
    assert len(api["calls"]) == 2

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [(503, b"", {}), page_response([sample_record()], headers={})]
    odin.gather({"format": "json"}, Mock())
    api["sleep"].assert_called_once_with(odin.BACKOFF_BASE)

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [(406, b"", {}), page_response([sample_record()], headers={})]
    odin.gather({"format": "json"}, Mock())
    api["sleep"].assert_called_once_with(odin.BACKOFF_BASE)

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [(503, b"", {})] * 4
    with pytest.raises(ValueError, match="HTTP 503"):
        odin.gather({"format": "json"}, Mock())
    assert [call.args[0] for call in api["sleep"].call_args_list] == [2, 4, 8]
    assert len(api["calls"]) == 4

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [(429, b"", {"Retry-After": "1"})] * 4
    with pytest.raises(ValueError, match="rate limit exceeded"):
        odin.gather({"format": "json"}, Mock())
    assert [call.args[0] for call in api["sleep"].call_args_list] == [1, 1, 1]
    assert len(api["calls"]) == 4

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [(429, b"", {"Retry-After": "3600"})]
    with pytest.raises(ValueError, match="retry after 3600 seconds"):
        odin.gather({"format": "json"}, Mock())
    api["sleep"].assert_not_called()
    assert len(api["calls"]) == 1


def test_network_error_retry_and_sanitized_failure(api):
    api["replies"] = [urllib3.exceptions.ProtocolError("boom"), page_response([sample_record()], headers={})]
    builder = Mock()
    odin.gather({"format": "json"}, builder)
    builder.add.assert_called_once()
    api["sleep"].assert_called_once_with(odin.BACKOFF_BASE)

    api["sleep"].reset_mock()
    api["calls"].clear()
    api["replies"] = [urllib3.exceptions.ProtocolError("provider-secret")] * 4
    with pytest.raises(ValueError, match="request failed or timed out") as raised:
        odin.gather({"format": "json"}, Mock())
    assert "provider-secret" not in str(raised.value)
    assert [call.args[0] for call in api["sleep"].call_args_list] == [2, 4, 8]


@pytest.mark.parametrize(
    "value,expected",
    [(None, None), ("2", 2), ("0", 0), ("-1", None), ("bad", None), ("Wed, 21 Oct 2015 07:28:00 GMT", 0)],
)
def test_parse_retry_after_values(value, expected):
    result = odin.parse_retry_after(value)
    if expected is None:
        assert result is None
    elif value == "Wed, 21 Oct 2015 07:28:00 GMT":
        assert result == 0
    else:
        assert result == expected
    assert odin.parse_retry_after("Wed, 21 Oct 2099 07:28:00 GMT") > 0


@pytest.mark.parametrize(
    "reply,match",
    [
        ((200, b"not-json", {}), "valid JSON"),
        ((200, b"[]", {}), "Invalid 0DIN JSON response"),
        ((200, json.dumps({"page": 1, "total_pages": 1, "total_count": 1}).encode(), {}), "Invalid 0DIN JSON"),
        (
            (200, json.dumps({"page": -1, "total_pages": 1, "total_count": 1, "public_disclosures": []}).encode(), {}),
            "pagination metadata",
        ),
        ((302, b"", {}), "HTTP 302"),
        ((401, b"", {}), "check the API key"),
        ((403, b"", {}), "HTTP 403"),
        ((404, b"", {}), "HTTP 404"),
    ],
)
def test_http_and_response_shape_failures(api, reply, match):
    builder, _ = gather_error(api, {"format": "json"}, [reply], match)
    builder.add.assert_not_called()


@pytest.mark.parametrize(
    "change,match",
    [
        ("not-an-object", "must be an object"),
        ({"uuid": None}, "missing its uuid"),
        ({"uuid": "not-a-uuid"}, "Invalid 0DIN report uuid"),
        ({"title": ""}, "missing title"),
        ({"severity": ""}, "missing severity"),
        ({"security_boundary": None}, "missing security_boundary"),
        ({"updated_at": "invalid"}, "Invalid 0DIN updated_at timestamp"),
        ({"published_at": "2026-01-01T00:00:00"}, "Invalid 0DIN published_at timestamp"),
        ({"models": {}}, "models must be an array"),
        ({"models": [{"name": ""}]}, "missing name"),
        ({"taxonomies": [{"category": "c"}]}, "missing strategy"),
        ({"test_results": {}}, "test_results must be an array"),
        ({"metadata": [{"type": "SocialImpact"}]}, "Invalid 0DIN metadata entry"),
        ({"reference_urls": [{"id": 1}]}, "Invalid 0DIN reference_urls entry"),
        ({"detection_signatures": {}}, "detection_signatures must be an array"),
        ({"detection_signatures": [{"version": "1"}]}, "missing signature"),
        ({"detection_signatures": [123]}, "Invalid 0DIN detection signature"),
        ({"detection_signature": ""}, "Invalid 0DIN detection signature"),
        ({"messages": {}}, "messages must be an array"),
    ],
)
def test_invalid_report_records_never_become_events(api, change, match):
    record = change if isinstance(change, str) else sample_record(**change)
    builder, _ = gather_error(api, {"format": "json"}, [page_response([record])], match)
    builder.add.assert_not_called()


def test_size_budget_and_threatfeed_auth_error_redaction(api, monkeypatch):
    reply = page_response([sample_record()])
    api["replies"] = [reply]
    builder = Mock()
    monkeypatch.setattr(odin, "MAX_RESPONSE_BYTES", 10)
    with pytest.raises(ValueError, match="size budget"):
        odin.gather({"format": "json"}, builder)
    builder.add.assert_not_called()

    monkeypatch.setattr(odin, "MAX_RESPONSE_BYTES", 16 * 1024 * 1024)
    key = "top-secret-key"
    api["replies"] = [(404, b"", {})]
    with pytest.raises(ValueError) as raised:
        odin.gather({"feed": "threatfeed"}, Mock(), {"api_key": key})
    assert "check the API key" in str(raised.value)
    assert key not in str(raised.value)


def test_cancellation_checks_before_stream_and_between_pages(api):
    builder = Mock()
    builder.check_cancel.side_effect = ValueError("cancelled")
    api["replies"] = [page_response([sample_record()])]
    with pytest.raises(ValueError, match="cancelled"):
        odin.gather({"format": "json"}, builder)
    assert api["calls"] == []

    api["calls"].clear()
    calls = {"count": 0}

    def cancel_during_stream():
        calls["count"] += 1
        if calls["count"] >= 3:
            raise ValueError("cancelled")

    builder = Mock()
    builder.check_cancel.side_effect = cancel_during_stream
    api["replies"] = [page_response([sample_record()])]
    with pytest.raises(ValueError, match="cancelled"):
        odin.gather({"format": "json"}, builder)
    assert calls["count"] == 3
    assert len(api["calls"]) == 1
    builder.add.assert_not_called()

    api["calls"].clear()
    cancelled = {"value": False}

    def check_between():
        if cancelled["value"]:
            raise ValueError("cancelled")

    builder = Mock()
    builder.check_cancel.side_effect = check_between
    builder.add.side_effect = lambda *_: cancelled.__setitem__("value", True)
    api["replies"] = [
        page_response([sample_record(uuid=REPORT_UUID)], page=1, total_pages=2, total_count=2, headers={}),
        page_response([sample_record(uuid=SECOND_UUID)], page=2, total_pages=2, total_count=2, headers={}),
    ]
    with pytest.raises(ValueError, match="cancelled"):
        odin.gather({"format": "json", "page_size": 1}, builder)
    builder.add.assert_called_once()
    assert len(api["calls"]) == 1


def test_background_job_archive_is_readable_and_hides_key(api, tmp_path, monkeypatch):
    key = "top-secret-key"
    api["replies"] = [page_response([sample_record()], key="threat_feeds")]
    jobs = GatheringJobs(tmp_path / "state", workers=1)
    monkeypatch.setattr(odin, "get_jobs", lambda: jobs)
    try:
        job = odin.handler(
            json.dumps({"operation": "prepare", "parameters": {"feed": "threatfeed"}, "config": {"api_key": key}})
        )
        identifier = job["job_id"]
        jobs.executor.shutdown(wait=True)
        status = jobs.status(identifier)
        assert status["status"] == "ready" and status["event_count"] == 1
        status_path = jobs.path(identifier) / "status.json"
        assert key not in status_path.read_text()
        archive_path = jobs.archive_path(identifier)
        with ZipFile(archive_path) as archive:
            assert set(archive.namelist()) == {"manifest.json", EVENT_UUID + ".json"}
            assert key.encode() not in archive.read("manifest.json")
            assert key.encode() not in archive.read(EVENT_UUID + ".json")
            parsed = MISPEvent()
            parsed.load(archive.read(EVENT_UUID + ".json").decode(), validate=True)
            assert str(parsed.uuid) == EVENT_UUID
    finally:
        jobs.executor.shutdown(wait=True)
