# TrendAI Vision One Endpoint

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Look up a Vision One endpoint by name, agent GUID or IP address. Run `trend_vision_one_endpoint` on `hostname`, `uuid`, `ip-src`, `ip-dst` attributes.

Uses the endpoint inventory query and checks each result for an exact match. The device alias stores the agent GUID. Names, MAC addresses and IPs are read from the inventory value fields. Login accounts are omitted.

## Configuration

Set `token` to a Trend Micro Vision One API token with read permission for `GET /v3.0/eiqs/endpoints`. Omit the Bearer prefix.

Set `TMV1_URL` in the misp-modules service environment to the HTTPS API origin for your tenant before use. The cookbook default is `https://api.xdr.trendmicro.com` (US). Keep HTTP debug logging disabled to avoid recording credentials or tenant data.

## Results

Use the endpoint name as a hostname or the agent GUID as a UUID. The device template accepts a single MAC address, so additional addresses appear in its description. Inventory field update times are excluded from observation dates.

Observation times are stored in UTC as native `first_seen` and `last_seen` fields on objects and their attributes. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests are limited to ten pages and 1,000 records. Exceeding either limit returns an error. Empty searches return a linked annotation.

[API cookbook](https://github.com/trendmicro/tm-v1-api-cookbook/tree/main/detection-and-response) · [API examples](https://github.com/trendmicro/tm-v1-api-mockup/tree/main/src/main/resources/mappings/xdr/v3/search)
