# OpenCVE Lookup

**Topics** [Vulnerabilities and advisories](../mkdocs/topics.md#vulnerabilities-and-advisories)

Expand a `vulnerability` attribute containing a CVE ID through the
[OpenCVE v2 API](https://docs.opencve.io/api/). Configure an Organization API
token as `apikey`. The module server can set `OPENCVE_API_URL` to the HTTPS
v2 API root of a self-hosted instance. It defaults to
`https://app.opencve.io/api/v2`.

The result uses existing `vulnerability`, `weakness` and `annotation` objects.
It preserves the newest available CVSS version in the vulnerability object and
retains the provider metrics, affected vendor and product entries, and any
references in a linked annotation. Catalog creation and update timestamps go
into `created` and `modified`. The CVE endpoint does not supply an observation
window for the vulnerability, so `first_seen` and `last_seen` are unset.

Run `pytest tests/test_opencve.py` for mocked API tests.
