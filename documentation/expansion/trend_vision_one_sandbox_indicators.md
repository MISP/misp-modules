# TrendAI Vision One Sandbox Indicators

**Topics** [Sandbox analysis](../mkdocs/topics.md#sandbox-analysis), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Extract suspicious indicators from a completed Vision One sandbox analysis. Run `trend_vision_one_sandbox_indicators` on `text`, `uuid` attributes.

Uses the analysis result ID to retrieve associated file hashes, IPs, domains, URLs and senders. Each indicator links to the submitted ID and, when available, to the root file identified by rootSha1.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/sandbox/analysisResults/{id}/suspiciousObjects`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Provide the analysis result ID. Risk levels are kept as context. Expiration and analysis completion times do not set observation bounds. Root files do not inherit dates from associated indicators.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/sandbox-submission) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/sandbox/report) · [Trend Python SDK](https://github.com/trendmicro/tm-v1-pytv1/blob/main/src/pytmv1/api/sandbox.py)
