# TrendAI Vision One Intelligence Sweep

**Topics** [Indicator sharing](../mkdocs/topics.md#indicator-sharing), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Check an existing Vision One intelligence sweep by task ID. Run `trend_vision_one_sweep` on `text`, `uuid` attributes.

Retrieves the task status, report ID and hit flag. An unfinished task is never treated as a negative result. The module does not upload indicators, initiate a sweep or follow temporary download URLs.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/threatintel/tasks`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Provide a sweep task ID from the intelligence report workflow. Task creation and completion times are operational metadata. Only explicit observation bounds populate the report dates.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/ioc-intelligence-sweeping)
