# URLScan Lookup

**Topics** [URLs and web archives](../mkdocs/topics.md#urls-and-web-archives)

Set `mode=search` to query the [urlscan.io scan archive](https://urlscan.io/docs/search/).
Search accepts domains, hostnames, IP addresses, URLs and SHA-256 values.
It uses the public archive when `apikey` is unset. `max_results` defaults
to 10 and accepts 1–50. The archive lookup performs one search request.

Each archived result uses existing MISP object templates and links to the
original attribute and canonical scan report. Archive attributes use
`to_ids=false`. As in scan mode, an object's `first_seen` and `last_seen`
are both set to the provider's `task.time` when it is available. These
represent the recorded scan timestamp.

The default `mode=scan` submits a scan using the configured API key and
waits for the report. SHA-256 attributes require search mode.

Run `pytest tests/test_urlscan.py` to test both modes with mocked responses.
