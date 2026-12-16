# TrendAI Vision One Sandbox Analysis

**Topics** [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation), [Sandbox analysis](../mkdocs/topics.md#sandbox-analysis)

Retrieve an existing Vision One Sandbox Analysis result by result ID. Run `trend_vision_one_sandbox` on `text`, `uuid` attributes.

Returns a sandbox report with risk level, detection names and threat types. File digests and analyzed URLs are linked when present. The module does not submit samples or download reports.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/sandbox/analysisResults/{id}`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Use the analysis result ID from the completed task resource location. The analysis completion time is report metadata. It does not establish when the sample was observed.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/sandbox-submission) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/sandbox/analysis)
