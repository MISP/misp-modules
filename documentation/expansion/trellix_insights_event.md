# Trellix Insights Event

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve Insights executions by file hash or campaign UUID. Run `trellix_insights_event` on `md5`, `sha256`, `uuid` attributes.

Configure `client_id`, `client_secret` and `api_key` for the same Trellix tenant. The default scope is `ins.user`. Set `insights_scope` to `ins.suser` or `ins.ms.r` if required by your subscription.

Fetches up to four pages of 25 events. Links execution IDs and agent IDs to the observed files and omits tenant and server IDs. Returns edr-report and file objects.

The module supports the [flat Events response](https://helpcenter.threatq.com/assets/PDFs/Integrations/Trellix_Insights_CDF_Guide_v1.0.0.pdf#page=22) with `metadata.nextOffset` and the JSON:API response with `links.next`. It combines MD5, SHA-1 and SHA-256 values from event fields and `iocs` into one file per execution.

The event `timestamp` supplies both bounds for a single execution. Separate events retain separate observation times. The module writes available observation bounds to the objects and their attributes. Missing bounds stay unset.

The lookup sends the attribute value to Trellix. Results link to the original attribute and derived attributes have `to_ids=false`. Review tenant data before sharing. Empty results produce a linked annotation. HTTP errors are reported to MISP.

[Trellix Developer Portal](https://developer.manage.trellix.com/public/mvision/apis/home) · [OpenAPI specification](https://s3-us-west-2.amazonaws.com/mvision-developerhub-prod-content/mvapi/swagger/insights/yaml/events.yaml)
