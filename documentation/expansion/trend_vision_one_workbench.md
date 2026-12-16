# TrendAI Vision One Workbench Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Case management](../mkdocs/topics.md#case-management), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve one Vision One Workbench alert with linked hosts and indicators. Run `trend_vision_one_workbench` on `text` attributes.

Maps the alert model, status, severity, score, affected hosts and supported file, network and email indicators. The module omits account entities and command lines and leaves the investigation status unchanged.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/workbench/alerts/{id}`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Supply the alert ID as text, for example WB-9002-20220906-00025. The incident uses the earliest and latest matched events or filters when explicit observation dates are absent. Indicator windows are independent and include firstSeenDateTimes and lastSeenDateTimes arrays. Alert creation and administrative updates are excluded.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/check-incident-details) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/workbench/alert)
