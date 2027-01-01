# 0DIN gathering

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Vulnerabilities and advisories](../mkdocs/topics.md#vulnerabilities-and-advisories)

Collect public 0DIN GenAI vulnerability disclosures or licensed 0DIN Threat
Feed reports into a standard MISP feed ZIP using gathering contract version 2.
The default public mode requires no API key.

| Parameter | Default | Meaning |
| --- | --- | --- |
| `feed` | `public` | `public` reads the no-key disclosures API. `threatfeed` reads the licensed JSON API and requires `api_key`. |
| `format` | `stix` | Public disclosure format: `stix` (STIX 2.1) or `json`. Threatfeed uses `json` only. |
| `page_size` | `100` | Records per page, from 1 to 100. |
| `max_events` | `0` | Optional event budget; exceeding it fails the job. Zero means unlimited. |

The producer does not expose date filters: the public disclosures API documents
only `page` and `per_page`. Use `max_events` to bound a feed or select a narrow
feed in MISP.

## Get your own 0DIN Threat Feed key

The public disclosures feed works without an API key. The licensed Threat
Feed, including sample exploit prompts, requires a 0DIN Threat Feed key:
[Get your own 0DIN Threat Feed key](https://0din.ai/contact?intent=intel-access&utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=odin_guide_cta).

## Public disclosures

Public mode requests `https://0din.ai/api/v1/disclosures` with `page` and
`per_page`. By default it sends `Accept: application/stix+json` and converts the
STIX 2.1 report extension into the same report record as the JSON API. Set
`format` to `json` to request `application/json` instead. Both representations
of the same report produce the same MISP event; optional STIX fields absent when
null or empty are normalized to the JSON record shape.

```json
{
  "module": "odin",
  "operation": "prepare",
  "parameters": {
    "feed": "public",
    "format": "stix",
    "page_size": 100,
    "max_events": 0
  },
  "config": {}
}
```

## Licensed threatfeed

Configure the 0DIN Threat Feed API key as server-local module configuration so
MISP redacts it from module settings, or pass `api_key` in `config`. Select
`feed` `threatfeed`; omit `format` or set it to `json`.

```json
{
  "module": "odin",
  "operation": "prepare",
  "parameters": {
    "feed": "threatfeed",
    "page_size": 100
  },
  "config": {
    "api_key": "your-0din-api-key"
  }
}
```

Threatfeed requests go to `https://0din.ai/api/v1/threatfeed` with the key in
the `Authorization` header. The key is not sent in a URL, stored in job status,
or written to the feed archive. The public feed never sends a configured key,
even when `api_key` is present.

Poll `GET /gathering/jobs/<job_id>`, download
`GET /gathering/jobs/<job_id>/feed.zip` when ready, and release the job with
`DELETE /gathering/jobs/<job_id>`. The archive contains `manifest.json` and
`<event-uuid>.json` files. See the [gathering guide](../mkdocs/gathering-guide.md)
for storage, cancellation, revisions and retention settings.

## Event mapping

Each 0DIN report UUID becomes one event. Event, object and attribute identifiers
are deterministic UUIDv5 values scoped to `0din.ai`, so repeated imports and
collections on another module instance produce the same MISP records. The
upstream `updated_at` timestamp is the event, object and attribute revision
time. Event date metadata uses `published_at`, falling back to `disclosed_at`
and then `updated_at`.

The event is titled `0DIN report: <title>`, has organisation-only distribution,
is marked published and uses analysis level completed and undefined threat
level. Every event carries the local origin tags
`misp-gathering:module="odin"` and `misp-gathering:source="0din.ai"`, plus
source-derived local tags `0din:severity="<severity>"` and
`0din:security-boundary="<boundary>"`. See
[local origin tags](../mkdocs/gathering-guide.md#local-origin-tags) for import and
synchronisation behavior.

An `odin-report` object contains the source identity and mapped report fields:

- `report-uuid`, `title`, `summary` and `detail`.
- `severity`, `security-boundary` and `source`.
- `disclosed-at`, `published-at` and `updated-at` when supplied.
- `model` for affected models as `Vendor: Model` (or the model name when no
  vendor is supplied).
- `taxonomy` for jailbreak taxonomy triplets as
  `category:strategy:technique`.
- `detection-signature` for versioned signatures as `version: signature` in
  threatfeed mode.
- `metadata` for synthesized status entries as `type: result`.
- `reference` for external reference URLs.
- `source-url` for the 0DIN report page: `/threatfeed/<uuid>/public` in public
  mode or `/threatfeed/<uuid>` in threatfeed mode.

Source-page links use the public disclosure or threatfeed URL described above.
Copy the bundled
[`odin-report` template](https://github.com/MISP/misp-modules/blob/main/misp_modules/data/odin-report/definition.json)
to `app/files/misp-objects/objects/odin-report/definition.json` on the MISP
server and refresh Object Templates to make the template available in MISP.

An `annotation` object holds the source link and the complete report record as
canonical JSON, including `test_results`, `messages`, `variant_prompts` and
other provider fields that are not mapped individually. Unordered source
collections are sorted in the preserved record so reordered API responses
produce byte-identical events. All generated attributes disable IDS export and
correlation; `to_ids` is false for analyst review.

## Limits and failure behavior

Requests use TLS verification with the certifi CA bundle, finite connect and
read timeouts, no redirects, no automatic retries and a 16 MiB response budget.
The producer checks cancellation before requests, between pages and while
streaming each page. Workers use `urllib3` directly, so API-key requests do not
pass through the requests debug tracer.

Pagination accepts `page`, `total_pages` and `total_count` from JSON pages and
cross-checks the `X-Page`, `X-Total-Pages`, `X-Total-Count` and `X-Next-Page`
response headers. STIX pages use those headers as their pagination metadata.
Non-advancing or skipped pages, repeated cursors, conflicting headers, changed
metadata between pages and incomplete totals fail generation; no partial ZIP is
published. Pagination is bounded to 1000 pages, and `max_events` fails the job
instead of silently truncating the feed.

0DIN documents 25 requests per minute. The producer waits 2.4 seconds between
pages, honors `Retry-After` on HTTP 429 and retries transient 406/5xx and request
errors with capped exponential backoff (2, 4 and 8 seconds), up to 4 attempts.
A `Retry-After` longer than 60 seconds fails the job so the worker does not
hammer a rate-limited service or sleep through a long penalty. HTTP 401, 403
and 404 errors and invalid records fail without exposing the configured key.

The 0DIN Threat Feed API is licensed content for licensed users only and must
not be redistributed publicly. Public disclosures are published by 0DIN under
its public disclosure policy. Keep the feed's MISP distribution
organisation-only and follow the [0DIN API terms](https://0din.ai/docs/threat-feed/api)
and [public API definition](https://0din.ai/api-docs/v1/public.yaml).

Requests use the following sources:

- [0DIN public API definition](https://0din.ai/api-docs/v1/public.yaml)
- [0DIN Threat Feed API documentation](https://0din.ai/docs/threat-feed/api)
- [0DIN Threat Feed](https://0din.ai/marketing/threat_intel?utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=odin_guide_references)
- [Get your own 0DIN Threat Feed key](https://0din.ai/contact?intent=intel-access&utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=odin_guide_references_cta)
