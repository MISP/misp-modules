# Trellix ePO Event

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve an ePO threat event by event UUID. Run `trellix_epo_event` on `uuid` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. Grant the client `epo.evt.r`.

Links the analyzer, threat details and action to an optional target file. Trellix documents a three-day retention period for events. Returns edr-report and file objects.

Uses `detectedutc` or the event `timestamp` for both bounds of the observation. The server receipt time is excluded. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/manageability_and_automation/yaml/v2-events.yaml)
